//! Client-side fetch operations: the verified paths from a peer's
//! answers into the local store.
//!
//! Everything here is trustless toward the serving peer: range bytes are
//! bao-verified against the object root as they decode into the store
//! (`Store::write_slice`), GetMany blobs are whole-hash verified by
//! `Store::insert_bytes`, and signed content is returned raw for the
//! caller to signature-verify (`epix-content`). A lying peer costs a
//! wasted fetch, never corrupt state.

use std::ops::Range;
use std::sync::Arc;

use epix_blob::bitfield::GroupBits;
use epix_blob::store::Store;
use epix_blob::{Ns, ObjId};

use crate::conn::Conn;
use crate::msg::{err, valid_user_page, FrameBody, Req, Resp, USER_CURSOR_BYTES, USER_PAGE_LIMIT};

// Client-side caps on a multi-frame reply. The peer decides when a stream
// ends (`last: true`), so every drain loop needs its own budget or a peer
// that never terminates grows our accumulator without bound. The honest
// server fills each frame to BATCH_BUDGET before sending the next, so a
// real reply hits its entry cap long before the frame cap.
const MAX_LIST_ENTRIES: usize = 100_000;
const MAX_UPDATE_HINTS: usize = 100_000;
const MAX_REPLY_FRAMES: usize = 4096;
/// Cap on a reassembled `GetSigned` body. Generous for a content.json (the
/// biggest real ones are a couple of MiB) and finite, so a peer cannot
/// stream unbounded bytes into our RAM on a request that has no other size
/// hint. Public because the serving side caps its read at the same value:
/// serving less than a client accepts makes such a xite uncloneable.
pub const MAX_SIGNED_BYTES: usize = 8 << 20;

/// How long one `GetRange` stream waits for its NEXT frame. A peer that
/// answers once and then stalls would otherwise hold the stream open until
/// the whole connection dies. The scheduler caps the total wait, so this
/// only has to catch that, and stays generous.
const RANGE_FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

fn proto_err(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.into())
}

fn remote_err(code: u16, msg: &str) -> std::io::Error {
    let kind = match code {
        err::NOT_FOUND => std::io::ErrorKind::NotFound,
        err::LIMIT | err::BUSY => std::io::ErrorKind::QuotaExceeded,
        _ => std::io::ErrorKind::Other,
    };
    std::io::Error::new(kind, format!("peer: {code} {msg}"))
}

/// A typed BUSY (`Resp::Busy`): the peer refused right now and said when
/// to come back. Carried as the payload of a `QuotaExceeded` io::Error so
/// every existing BUSY path treats it exactly like the legacy refusal;
/// the scheduler downcasts to it and sets its per-peer cooldown to the
/// server's hint (bounded there) instead of guessing.
#[derive(Debug)]
pub struct RetryAfter(pub std::time::Duration);

impl std::fmt::Display for RetryAfter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer busy, retry after {:?}", self.0)
    }
}

impl std::error::Error for RetryAfter {}

fn busy_err(retry_after_ms: u32) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::QuotaExceeded,
        RetryAfter(std::time::Duration::from_millis(retry_after_ms as u64)),
    )
}

/// A rejected [`Req::Update`], kept typed so the publishing layer can
/// distinguish a temporary Busy response from a permanent refusal. Generic
/// `io::ErrorKind::QuotaExceeded` cannot carry that distinction because the
/// wire maps both `LIMIT` and legacy `BUSY` to it.
#[derive(Debug)]
pub enum PushUpdateError {
    /// The peer is alive but cannot accept this Update yet. New peers carry an
    /// exact retry hint; legacy `Err { BUSY }` peers leave it absent.
    Busy {
        message: String,
        retry_after: Option<std::time::Duration>,
    },
    /// A protocol, transport, or permanent remote refusal.
    Refused(std::io::Error),
}

impl std::fmt::Display for PushUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy {
                message,
                retry_after: Some(delay),
            } => {
                write!(f, "{message}, retry after {delay:?}")
            }
            Self::Busy {
                message,
                retry_after: None,
            } => f.write_str(message),
            Self::Refused(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PushUpdateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Busy { .. } => None,
            Self::Refused(error) => Some(error),
        }
    }
}

// Advertising `caps::RETRY_AFTER` in our Hello means the server may answer
// ANY request with `Resp::Busy` (its serve-slots gate refuses before it
// even looks at the request type), so every decoder below must map Busy to
// the refusal error, not the catch-all protocol error - a refusal scores a
// peer "come back later", a protocol error strikes it.

/// Fires a best-effort `Conn::cancel_now` for its stream when dropped while
/// still armed, so an abandoned in-flight fetch stops the peer's encode
/// (see `fetch_many`; the range path uses [`RangeGuard`], which also
/// salvages). Disarm (`armed = false`) once the reply arrives.
struct CancelOnAbandon<'a> {
    conn: &'a Conn,
    stream: u64,
    armed: bool,
}

impl Drop for CancelOnAbandon<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.conn.cancel_now(self.stream);
        }
    }
}

/// New slice bytes between incremental verified commits. Each flush
/// re-decodes the buffered prefix from the start, so the threshold trades
/// redundant hashing (cheap, blake3) against how many bytes a mid-transfer
/// failure can lose. 256 KiB means a 1 MiB batch dying at 90% keeps ~3/4.
const FLUSH_BYTES: usize = 256 * 1024;

/// A reader that bumps the shared progress counter as the verified decode
/// consumes it, so a flush's own disk commit counts as transfer liveness:
/// the scheduler's stall watcher (`sched::race_batch`) must never mistake
/// our disk-commit latency for a peer that stopped sending.
struct BumpReads<'a> {
    inner: &'a [u8],
    progress: &'a std::sync::atomic::AtomicU64,
}

impl std::io::Read for BumpReads<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = std::io::Read::read(&mut self.inner, buf)?;
        if n > 0 {
            self.progress.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(n)
    }
}

/// The receive buffer of one in-flight `GetRange`, with incremental
/// verified commits: a flush decodes the buffered slice prefix into the
/// store (`Store::write_slice_partial`), so the groups received so far
/// survive a later timeout or abandonment. At most one flush runs at a
/// time and the frame loop never awaits a running one (it reaps finished
/// flushes between frames), so the loop keeps reading — and the shared
/// progress counter keeps moving — while the disk works; an awaited flush
/// would freeze the counter and read as a peer stall to the scheduler.
/// Each flush is still a SHORT blocking task, never one that lives for the
/// whole transfer, which would hold tokio's paused test clock
/// (auto-advance is inhibited while a blocking task runs) and deadlock the
/// sim harness.
struct SliceSink {
    store: Arc<Store>,
    obj: ObjId,
    ranges: Vec<Range<u64>>,
    now: u64,
    buf: Vec<u8>,
    /// `buf` length at the last flush; a drop with nothing new skips the
    /// salvage pass.
    flushed: usize,
    /// The one in-flight incremental commit, reaped between frames.
    pending: Option<tokio::task::JoinHandle<std::io::Result<u64>>>,
}

impl SliceSink {
    /// Start the decode-and-commit of the buffered prefix on the blocking
    /// pool. Mid-stream the buffer legitimately ends inside a leaf, so
    /// `UnexpectedEof` is expected on a non-`terminal` flush — the groups
    /// that did verify are committed regardless; any other decode error
    /// means the peer sent bytes that do not verify. Resolves to the
    /// verified payload bytes the pass wrote.
    fn spawn_flush(
        &mut self,
        terminal: bool,
        progress: &Arc<std::sync::atomic::AtomicU64>,
    ) -> tokio::task::JoinHandle<std::io::Result<u64>> {
        self.flushed = self.buf.len();
        let store = self.store.clone();
        let obj = self.obj;
        let ranges = self.ranges.clone();
        let bytes = self.buf.clone();
        let now = self.now;
        let progress = progress.clone();
        tokio::task::spawn_blocking(move || {
            let reader = BumpReads { inner: &bytes[..], progress: &progress };
            let res = store.write_slice_partial(obj, &ranges, reader, now);
            match res {
                Ok(held) => Ok(held),
                Err(e) if !terminal && e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
                Err(e) => Err(e),
            }
        })
    }

    /// Take one data frame of the slice: bounds-check it against the
    /// request's byte `cap`, buffer it, and keep the incremental commit
    /// pipeline moving. Returns whether the frame was the terminal one.
    async fn absorb(
        &mut self,
        last: bool,
        bytes: &[u8],
        cap: u64,
        progress: &Arc<std::sync::atomic::AtomicU64>,
    ) -> std::io::Result<bool> {
        // The byte cap is the only bound on the frame loop, so a frame
        // that adds no bytes must not be allowed to repeat forever.
        // FrameSink only emits a non-terminal frame once it is full
        // (server.rs), so no honest server sends one.
        if bytes.is_empty() && !last {
            return Err(proto_err("peer sent an empty non-terminal data frame"));
        }
        if self.buf.len() as u64 + bytes.len() as u64 > cap {
            return Err(proto_err("peer sent more slice bytes than the request implies"));
        }
        progress.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
        self.buf.extend_from_slice(bytes);
        if last {
            return Ok(true);
        }
        // Incremental verified commit of the received prefix, so a
        // failure later in the transfer keeps these groups. Reap a
        // finished commit (surfacing verify errors) and start the
        // next once enough new bytes buffered — never awaiting a
        // running one, so the frame loop (and the progress counter
        // the stall watcher reads) is never frozen by the disk.
        self.reap(false).await?;
        if self.pending.is_none() && self.buf.len() - self.flushed >= FLUSH_BYTES {
            let flush = self.spawn_flush(false, progress);
            self.pending = Some(flush);
        }
        Ok(false)
    }

    /// Reap the in-flight flush: with `wait` it is awaited, otherwise only
    /// a FINISHED one is collected (never blocking the frame loop). A
    /// flush error (bytes that failed verification) surfaces here.
    async fn reap(&mut self, wait: bool) -> std::io::Result<()> {
        let Some(handle) = &self.pending else { return Ok(()) };
        if !wait && !handle.is_finished() {
            return Ok(());
        }
        let handle = self.pending.take().expect("pending flush");
        handle.await.map_err(|e| std::io::Error::other(e.to_string()))??;
        Ok(())
    }
}

/// Fires when an in-flight `GetRange` is dropped while still armed (the
/// scheduler abandoning a stalled batch or a losing duplicate racer, a
/// caller timing the future out): a best-effort Cancel so the peer stops
/// encoding, plus a detached salvage decode of any received-but-unflushed
/// bytes — everything that verifies stays in the store. Disarm once the
/// terminal frame lands (the final flush commits everything).
struct RangeGuard<'a> {
    conn: &'a Conn,
    stream: u64,
    armed: bool,
    sink: SliceSink,
}

impl Drop for RangeGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.conn.cancel_now(self.stream);
        if self.sink.buf.len() > self.sink.flushed {
            let store = self.sink.store.clone();
            let obj = self.sink.obj;
            let ranges = std::mem::take(&mut self.sink.ranges);
            let bytes = std::mem::take(&mut self.sink.buf);
            let now = self.sink.now;
            // A plain thread, not the runtime's blocking pool: drop may run
            // while the runtime itself is shutting down.
            std::thread::spawn(move || {
                let _ = store.write_slice_partial(obj, &ranges, &bytes[..], now);
            });
        }
    }
}

/// Fetch byte ranges of `obj` from a peer and land them (verified) in
/// the store. The object must already be `ensure_sparse`'d. Returns the
/// verified payload bytes written.
pub async fn fetch_ranges(
    conn: &Conn,
    store: &Arc<Store>,
    obj: ObjId,
    size: u64,
    ranges: &[Range<u64>],
    deadline_ms: u32,
    now: u64,
) -> std::io::Result<usize> {
    let progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
    fetch_ranges_observed(conn, store, obj, size, ranges, deadline_ms, now, &progress).await
}

/// [`fetch_ranges`], reporting liveness: `progress` is bumped by every
/// received byte (and by the incremental commits decoding them), so the
/// scheduler can tell a slow-but-moving transfer from a stalled one.
///
/// Progress is durable: every FLUSH_BYTES the buffered slice prefix is
/// verified-decoded into the store, and abandonment salvages the tail
/// ([`RangeGuard`]) — a timeout keeps every group that made it, instead of
/// discarding the whole batch.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_ranges_observed(
    conn: &Conn,
    store: &Arc<Store>,
    obj: ObjId,
    size: u64,
    ranges: &[Range<u64>],
    deadline_ms: u32,
    now: u64,
    progress: &Arc<std::sync::atomic::AtomicU64>,
) -> std::io::Result<usize> {
    let req_ranges: Vec<(u64, u64)> = ranges.iter().map(|r| (r.start, r.end)).collect();
    let mut rx = conn
        .request_stream(Req::GetRange { obj, size, ranges: req_ranges, deadline_ms })
        .await?;

    // Cancel-on-abandon + salvage: the scheduler duplicates a stalled range
    // onto other peers (`sched::race_batch`) and drops the losers the
    // moment one wins. A dropped fetch future must tell its peer to STOP
    // encoding, or the loser keeps pushing a full slice we already have
    // from the winner; anything received that still verifies is committed
    // rather than thrown away. Disarmed once the terminal frame lands, so
    // a cleanly completed fetch never cancels.
    let mut guard = RangeGuard {
        conn,
        stream: rx.id,
        armed: true,
        sink: SliceSink {
            store: store.clone(),
            obj,
            ranges: ranges.to_vec(),
            now,
            buf: Vec::new(),
            flushed: 0,
            pending: None,
        },
    };

    // Bounded: requested bytes + ~2% outboard overhead + 1 MiB slack.
    let requested: u64 = ranges.iter().map(|r| r.end - r.start).sum();
    let cap = (requested + requested / 50 + (1 << 20)).min(crate::server::MAX_BYTES_PER_REQ * 2);
    loop {
        // Per-frame deadline: the byte cap only bounds a peer that keeps
        // sending, not one that answers a frame and then goes quiet.
        let next = match tokio::time::timeout(RANGE_FRAME_TIMEOUT, rx.recv()).await {
            Ok(next) => next,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "peer stalled mid-slice",
                ))
            }
        };
        match next {
            Some(FrameBody::Data { last, bytes }) => {
                if guard.sink.absorb(last, &bytes, cap, progress).await? {
                    break;
                }
            }
            Some(FrameBody::Resp { resp: Resp::Err { code, msg }, .. }) => {
                return Err(remote_err(code, &msg));
            }
            Some(FrameBody::Resp { resp: Resp::Busy { retry_after_ms }, .. }) => {
                return Err(busy_err(retry_after_ms));
            }
            Some(other) => return Err(proto_err(format!("unexpected frame {other:?}"))),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "connection closed mid-slice",
                ))
            }
        }
    }
    // The stream ended on its own; there is nothing to cancel and the final
    // flush commits everything, so the salvage pass has nothing to add.
    guard.armed = false;
    guard.sink.reap(true).await?;
    let held = guard
        .sink
        .spawn_flush(true, progress)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))??;
    Ok(held as usize)
}

/// Push a signed update to a peer: the content.json `signed` body plus the
/// version `modified`, per-file `diffs` (`inner_path -> encoded actions`),
/// the publisher's `sender_peers` dial-back addresses, and any `inline`
/// small objects. Returns Ok when the peer accepted it (whether newly
/// applied or already-known); Err on a protocol rejection or a closed link.
#[allow(clippy::too_many_arguments)]
pub async fn push_update(
    conn: &Conn,
    xite: &str,
    inner_path: &str,
    signed: &[u8],
    modified: f64,
    diffs: Vec<(String, Vec<u8>)>,
    sender_peers: Vec<String>,
    inline: Vec<(ObjId, Vec<u8>)>,
) -> Result<(), PushUpdateError> {
    let response = conn
        .request(Req::Update {
            xite: xite.into(),
            inner_path: inner_path.into(),
            signed: signed.to_vec(),
            inline,
            modified,
            diffs,
            sender_peers,
        })
        .await
        .map_err(PushUpdateError::Refused)?;
    match response {
        Resp::Ok => Ok(()),
        Resp::Err {
            code: err::BUSY,
            msg,
        } => Err(PushUpdateError::Busy {
            message: msg,
            retry_after: None,
        }),
        Resp::Busy { retry_after_ms } => Err(PushUpdateError::Busy {
            message: "peer busy".into(),
            retry_after: Some(std::time::Duration::from_millis(retry_after_ms as u64)),
        }),
        Resp::Err { code, msg } => Err(PushUpdateError::Refused(remote_err(code, &msg))),
        other => Err(PushUpdateError::Refused(proto_err(format!(
            "expected Ok, got {other:?}"
        )))),
    }
}

/// Fetch a signed content.json (raw bytes — caller verifies signature).
/// A big xite's content.json does not fit one frame (see `serve_signed`),
/// so this drains the stream until the terminal frame and concatenates,
/// instead of taking the first response. Bounded by [`MAX_SIGNED_BYTES`]:
/// the request carries no size hint, so without a cap a peer could stream
/// bytes into our RAM for as long as it liked.
pub async fn fetch_signed(conn: &Conn, xite: &str, inner_path: &str) -> std::io::Result<Vec<u8>> {
    fetch_signed_bounded(conn, xite, inner_path, MAX_SIGNED_BYTES).await
}

/// Apply a narrower per-path limit while assembling a signed response.
pub async fn fetch_signed_bounded(
    conn: &Conn,
    xite: &str,
    inner_path: &str,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    let req = Req::GetSigned { xite: xite.into(), inner_path: inner_path.into() };
    signed_reply(conn, req, max_bytes, None)
        .await?
        .ok_or_else(|| proto_err("expected Signed body"))
}

/// Fetch a publisher proof on a link with negotiated ROOT_FRESHNESS.
/// The caller verifies it against the nonce, Xite and exact signed root.
pub async fn root_freshness(conn: &Conn, xite: &str, nonce: [u8; 32]) -> Option<Vec<u8>> {
    let req = Req::RootFreshness { xite: xite.into(), nonce };
    let mut rx = conn.request_stream(req).await.ok()?;
    match rx.recv().await? {
        FrameBody::Resp { last: true, resp: Resp::Payload { bytes } }
            if bytes.len() == crate::proof::LEN => Some(bytes),
        _ => None,
    }
}

/// Check an already verified root on a link with negotiated CONDITIONAL_ROOT.
/// Only a valid proof returns None. A different body comes back in the same
/// request and still needs the caller's ordinary signature verification.
pub async fn check_root_bounded(
    conn: &Conn,
    xite: &str,
    local: &[u8],
    max_bytes: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    if local.len() > max_bytes.min(MAX_SIGNED_BYTES) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "local root exceeds signed body limit",
        ));
    }
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| std::io::Error::other("no OS entropy"))?;
    let (check, proof) = crate::msg::root_challenge(xite, &nonce, local);
    let req = Req::CheckRoot { xite: xite.into(), nonce, check: check.into() };
    signed_reply(conn, req, max_bytes, Some(proof)).await
}

async fn signed_reply(
    conn: &Conn,
    req: Req,
    max_bytes: usize,
    expected: Option<blake3::Hash>,
) -> std::io::Result<Option<Vec<u8>>> {
    let limit = max_bytes.min(MAX_SIGNED_BYTES);
    let mut rx = conn.request_stream(req).await?;
    let mut out: Vec<u8> = Vec::new();
    let mut frames = 0usize;
    loop {
        match rx.recv().await {
            Some(FrameBody::Resp { last, resp: Resp::Signed { bytes } }) => {
                frames += 1;
                if frames > MAX_REPLY_FRAMES || out.len() + bytes.len() > limit {
                    return Err(proto_err("oversize Signed reply"));
                }
                out.extend_from_slice(&bytes);
                if last {
                    return Ok(Some(out));
                }
            }
            Some(FrameBody::Resp { last, resp: Resp::RootMatch { proof } }) => {
                if last && frames == 0 && expected.is_some_and(|digest| digest == proof) {
                    return Ok(None);
                }
                return Err(proto_err("invalid or unexpected root proof"));
            }
            Some(FrameBody::Resp { resp: Resp::Err { code, msg }, .. }) => {
                return Err(remote_err(code, &msg))
            }
            Some(FrameBody::Resp { resp: Resp::Busy { retry_after_ms }, .. }) => {
                return Err(busy_err(retry_after_ms))
            }
            Some(other) => return Err(proto_err(format!("expected Signed, got {other:?}"))),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "connection closed mid-signed",
                ))
            }
        }
    }
}

/// Signed files changed since `since`: (inner_path, modified, size).
/// A big xite's list spans several frames (see `serve_signed_list`), so
/// this drains the stream until the terminal frame instead of taking the
/// first response.
pub async fn list_signed(
    conn: &Conn,
    xite: &str,
    since: u64,
) -> std::io::Result<Vec<(String, u64, u64)>> {
    let request = Req::ListSigned { xite: xite.into(), since };
    signed_list_reply(conn, request, MAX_LIST_ENTRIES, MAX_REPLY_FRAMES).await
}

/// A foreground hint lookup shares the ordinary signed-list protocol but
/// keeps at most two frames. A larger reply belongs to the regular sync.
pub async fn recent_signed(
    conn: &Conn,
    xite: &str,
    since: u64,
) -> std::io::Result<Vec<(String, u64, u64)>> {
    let request = Req::ListSigned { xite: xite.into(), since };
    signed_list_reply(conn, request, 512, 2).await
}

/// Ask a peer advertising `caps::USER_PAGE` for one bounded directory page.
/// The caller validates each hint against the Xite's signed directory rules
/// and fetches each manifest independently with `GetSigned`.
pub async fn list_users(
    conn: &Conn,
    xite: &str,
    after: &str,
) -> std::io::Result<Vec<(String, u64, u64)>> {
    if after.len() > USER_CURSOR_BYTES {
        return Err(proto_err("oversize user directory cursor"));
    }
    let request = Req::ListXid { xite: xite.into(), after: after.into() };
    let entries = signed_list_reply(conn, request, USER_PAGE_LIMIT, 8).await?;
    if !valid_user_page(after, &entries) {
        return Err(proto_err("invalid user directory page"));
    }
    Ok(entries)
}

/// Original entry point for clients that only mirror xID.
pub use list_users as list_xid;

async fn signed_list_reply(
    conn: &Conn,
    request: Req,
    max_entries: usize,
    max_frames: usize,
) -> std::io::Result<Vec<(String, u64, u64)>> {
    let mut rx = conn.request_stream(request).await?;
    let mut out: Vec<(String, u64, u64)> = Vec::new();
    let mut frames = 0usize;
    loop {
        match rx.recv().await {
            Some(FrameBody::Resp { last, resp: Resp::SignedList { entries } }) => {
                frames += 1;
                if frames > max_frames || out.len() + entries.len() > max_entries {
                    return Err(proto_err("oversize SignedList reply"));
                }
                out.extend(entries);
                if last {
                    return Ok(out);
                }
            }
            Some(FrameBody::Resp { resp: Resp::Err { code, msg }, .. }) => {
                return Err(remote_err(code, &msg))
            }
            Some(FrameBody::Resp { resp: Resp::Busy { retry_after_ms }, .. }) => {
                return Err(busy_err(retry_after_ms))
            }
            Some(other) => return Err(proto_err(format!("expected SignedList, got {other:?}"))),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "connection closed mid-list",
                ))
            }
        }
    }
}

/// Notified with each object id the moment its bytes verify and land in the
/// store, so a caller can materialize and report that one file instead of
/// waiting for the whole batch to finish. Sync (it runs on the receive path),
/// so a handler that does real work should hand the id off rather than block.
pub type OnObjLanded<'a> = Option<&'a (dyn Fn(ObjId) + Send + Sync)>;

/// Verify and insert one GetMany frame's items. Charges every item's bytes
/// against the reply budget (`received`/`cap`), skips ids we did not ask
/// for, and hash-verifies each kept blob on insert. Returns how many blobs
/// were inserted; their ids are added to `got` and reported to `on_obj`.
#[allow(clippy::too_many_arguments)]
async fn store_many_items(
    store: &Arc<Store>,
    want: &std::collections::HashSet<ObjId>,
    items: Vec<(ObjId, Vec<u8>)>,
    now: u64,
    received: &mut u64,
    cap: u64,
    got: &mut std::collections::HashSet<ObjId>,
    on_obj: OnObjLanded<'_>,
) -> std::io::Result<usize> {
    let mut inserted = 0usize;
    for (id, bytes) in items {
        // Unrequested bytes count against the budget too, or a
        // peer could stream junk blobs at us for free.
        *received += bytes.len() as u64;
        if *received > cap {
            return Err(proto_err("peer sent more GetMany bytes than the request implies"));
        }
        // Never persist a blob we did not ask for: insert_bytes
        // only proves the bytes hash to `id`, not that we wanted it.
        if !want.contains(&id) {
            continue;
        }
        // insert_bytes re-verifies BLAKE3(bytes) == id; a lying
        // peer's blob fails here and is not counted.
        // A timeout can drop this future while a blocking insert is still
        // queued. Keep cleanup pending until the insert itself has finished.
        let hold = store.hold_eviction_owned(id);
        let store = store.clone();
        let ok = tokio::task::spawn_blocking(move || {
            let _hold = hold;
            // A whole-blob insert must stay in the namespace the object was
            // reserved under: a shard pull that lands as one blob would
            // otherwise re-file its ciphertext as Plain, and the volunteer
            // shard budget (ns_bytes(Ns::Shard)) would never see it.
            let ns = store.object_ns(id).ok().flatten().unwrap_or(Ns::Plain);
            store.insert_bytes(id, ns, &bytes, now)
        })
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        if ok.is_ok() {
            got.insert(id);
            inserted += 1;
            if let Some(cb) = on_obj {
                cb(id);
            }
        }
    }
    Ok(inserted)
}

/// Fetch many small whole blobs in one round trip; each is hash-verified
/// on insert. Returns (inserted, missing) — missing ids simply weren't
/// in the response (the peer doesn't have them; try elsewhere).
///
/// `on_obj` fires per object as it lands, mid-batch. A batch is a whole
/// xite's small files, so reporting only at the end left the loading bar at
/// zero for the entire download and a forum's posts invisible until the last
/// one arrived.
pub async fn fetch_many(
    conn: &Conn,
    store: &Arc<Store>,
    objs: &[ObjId],
    now: u64,
    on_obj: OnObjLanded<'_>,
) -> std::io::Result<(usize, Vec<ObjId>)> {
    let mut rx = conn.request_stream(Req::GetMany { objs: objs.to_vec() }).await?;
    // Same contract as fetch_ranges: an abandoned or timed-out GetMany must
    // tell the peer to stop encoding instead of leaving it streaming.
    let mut guard = CancelOnAbandon { conn, stream: rx.id, armed: true };
    let want: std::collections::HashSet<ObjId> = objs.iter().copied().collect();
    // What an honest serve_many can send at most: one item per requested id,
    // each at most MAX_MANY_ITEM_BYTES.
    let cap = objs.len() as u64 * crate::server::MAX_MANY_ITEM_BYTES;
    let mut received = 0u64;
    let mut frames = 0usize;
    let mut got: std::collections::HashSet<ObjId> = std::collections::HashSet::new();
    let mut inserted = 0usize;
    loop {
        match rx.recv().await {
            Some(FrameBody::Resp { last, resp: Resp::Many { items } }) => {
                frames += 1;
                if frames > MAX_REPLY_FRAMES {
                    return Err(proto_err(
                        "peer sent more GetMany frames than the request implies",
                    ));
                }
                inserted += store_many_items(
                    store,
                    &want,
                    items,
                    now,
                    &mut received,
                    cap,
                    &mut got,
                    on_obj,
                )
                .await?;
                if last {
                    break;
                }
            }
            Some(FrameBody::Resp { resp: Resp::Err { code, msg }, .. }) => {
                return Err(remote_err(code, &msg));
            }
            Some(FrameBody::Resp { resp: Resp::Busy { retry_after_ms }, .. }) => {
                return Err(busy_err(retry_after_ms));
            }
            Some(other) => return Err(proto_err(format!("unexpected frame {other:?}"))),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "connection closed mid-batch",
                ))
            }
        }
    }
    // The stream ended on its own; there is nothing to cancel.
    guard.armed = false;
    let missing = objs.iter().filter(|o| !got.contains(o)).copied().collect();
    Ok((inserted, missing))
}

/// Which chunk groups of `obj` the peer holds.
pub async fn fetch_bitfield(conn: &Conn, obj: ObjId) -> std::io::Result<(u64, GroupBits)> {
    match conn.request(Req::GetBitfield { obj }).await? {
        Resp::Bitfield { size, runs } => {
            let bits = GroupBits::from_wire(&runs)
                .ok_or_else(|| proto_err("malformed bitfield runs"))?;
            if bits.ranges().last().is_some_and(|run| run.end > epix_blob::bitfield::group_count(size)) {
                return Err(proto_err("bitfield exceeds object size"));
            }
            Ok((size, bits))
        }
        Resp::Err { code, msg } => Err(remote_err(code, &msg)),
        Resp::Busy { retry_after_ms } => Err(busy_err(retry_after_ms)),
        other => Err(proto_err(format!("expected Bitfield, got {other:?}"))),
    }
}

/// Which of `addrs` the peer holds COMPLETE, as a bool per addr in the
/// same order (mirrors `fetch_bitfield` but for many objects at once). One
/// round trip regardless of how many shards a private file has; the packed
/// mask is unpacked LSB-first. A peer that answers a too-short mask (fewer
/// bits than addrs) reads as "not held" for the missing tail.
pub async fn fetch_has_shards(conn: &Conn, addrs: &[ObjId]) -> std::io::Result<Vec<bool>> {
    match conn.request(Req::HasShards { addrs: addrs.to_vec() }).await? {
        Resp::ShardMask { bits } => Ok((0..addrs.len())
            .map(|i| bits.get(i / 8).map(|b| b & (1 << (i % 8)) != 0).unwrap_or(false))
            .collect()),
        Resp::Err { code, msg } => Err(remote_err(code, &msg)),
        Resp::Busy { retry_after_ms } => Err(busy_err(retry_after_ms)),
        other => Err(proto_err(format!("expected ShardMask, got {other:?}"))),
    }
}

// --- Control plane (caps::CONTROL): the client helpers. All are
// single-response requests on the priority lane.

/// Propagation hints after `after`: (xite, modified) pairs + new cursor.
/// Spans frames on a busy relay (see `serve_updates`); `head` is taken
/// from the terminal frame, so a truncated poll never advances the cursor
/// past hints the caller did not receive.
pub async fn updates_since(conn: &Conn, after: u64) -> std::io::Result<(Vec<(String, i64)>, u64)> {
    let mut rx = conn.request_stream(Req::UpdatesSince { after }).await?;
    let mut out: Vec<(String, i64)> = Vec::new();
    let mut frames = 0usize;
    loop {
        match rx.recv().await {
            Some(FrameBody::Resp { last, resp: Resp::Updates { updates, head } }) => {
                frames += 1;
                if frames > MAX_REPLY_FRAMES || out.len() + updates.len() > MAX_UPDATE_HINTS {
                    return Err(proto_err("oversize Updates reply"));
                }
                out.extend(updates);
                if last {
                    return Ok((out, head));
                }
            }
            Some(FrameBody::Resp { resp: Resp::Err { code, msg }, .. }) => {
                return Err(remote_err(code, &msg))
            }
            Some(FrameBody::Resp { resp: Resp::Busy { retry_after_ms }, .. }) => {
                return Err(busy_err(retry_after_ms))
            }
            Some(other) => return Err(proto_err(format!("expected Updates, got {other:?}"))),
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "connection closed mid-poll",
                ))
            }
        }
    }
}

/// Peer exchange for `xite`: send what we know, get what we lack.
pub async fn pex(
    conn: &Conn,
    xite: &str,
    need: u32,
    have: Vec<epix_core::PeerAddr>,
) -> std::io::Result<Vec<epix_core::PeerAddr>> {
    let have = have.into_iter().filter(|peer| !peer.is_session()).collect();
    match conn.request(Req::Pex { xite: xite.into(), need, peers: have }).await? {
        Resp::Peers { peers } => Ok(peers),
        Resp::Err { code, msg } => Err(remote_err(code, &msg)),
        Resp::Busy { retry_after_ms } => Err(busy_err(retry_after_ms)),
        other => Err(proto_err(format!("expected Peers, got {other:?}"))),
    }
}

/// The peer's working tracker set (Beacon gossip).
pub async fn get_trackers(conn: &Conn) -> std::io::Result<Vec<String>> {
    match conn.request(Req::GetTrackers).await? {
        Resp::Trackers { trackers } => Ok(trackers),
        Resp::Err { code, msg } => Err(remote_err(code, &msg)),
        Resp::Busy { retry_after_ms } => Err(busy_err(retry_after_ms)),
        other => Err(proto_err(format!("expected Trackers, got {other:?}"))),
    }
}

/// One Kademlia RPC (payload encoded/decoded by epix-dht-net).
pub async fn kad(conn: &Conn, payload: Vec<u8>) -> std::io::Result<Vec<u8>> {
    match conn.request(Req::Kad { payload }).await? {
        Resp::Payload { bytes } => Ok(bytes),
        Resp::Err { code, msg } => Err(remote_err(code, &msg)),
        Resp::Busy { retry_after_ms } => Err(busy_err(retry_after_ms)),
        other => Err(proto_err(format!("expected Payload, got {other:?}"))),
    }
}

/// One tracker announce (payload encoded/decoded by epix-discovery).
pub async fn announce(conn: &Conn, payload: Vec<u8>) -> std::io::Result<Vec<u8>> {
    match conn.request(Req::Announce { payload }).await? {
        Resp::Payload { bytes } => Ok(bytes),
        Resp::Err { code, msg } => Err(remote_err(code, &msg)),
        Resp::Busy { retry_after_ms } => Err(busy_err(retry_after_ms)),
        other => Err(proto_err(format!("expected Payload, got {other:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::Frame;
    use epix_blob::verified::{encode_slice, OutboardBytes};

    fn test_data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i.wrapping_mul(31) % 251) as u8).collect()
    }

    /// A fetch abandoned mid-flight - the state a losing duplicate racer is
    /// left in when `sched::race_batch` drops it - must tell the serving peer
    /// to stop encoding. Here the server never answers, so the fetch stays
    /// suspended; dropping it must fire a Cancel for its stream.
    #[tokio::test]
    async fn dropping_an_inflight_fetch_cancels_the_stream() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _client_in) = Conn::start(a, true);
        // Keep the server's incoming receiver bound so the connection stays
        // open; its reader records inbound Cancel frames with no handler.
        let (server, mut server_in) = Conn::start(b, false);

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let obj = ObjId::of(b"unanswered");
        let size = 1000u64;
        store.ensure_sparse(obj, Ns::Plain, size, 1).unwrap();

        // Box::pin so `drop(fut)` drops the underlying future (running the
        // CancelOnAbandon guard); tokio::pin! would only drop a &mut.
        let want = [0..size];
        let mut fut = Box::pin(fetch_ranges(&client, &store, obj, size, &want, 0, 1));

        // Drive the fetch until the server receives its GetRange, capturing
        // the real stream id. The fetch itself never completes (unanswered).
        let stream = tokio::select! {
            _ = &mut fut => panic!("fetch must not complete without a response"),
            inc = server_in.recv() => inc.expect("server received the GetRange").stream,
        };

        // Abandon it: the Drop guard fires a synchronous best-effort Cancel.
        drop(fut);

        let saw_cancel = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if server.take_cancelled(stream) {
                    break true;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a dropped in-flight fetch should cancel its peer stream");
        assert!(saw_cancel);
    }

    /// The mirror case: a fetch that completes cleanly must NOT cancel - the
    /// guard has to disarm once the terminal frame lands, or every healthy
    /// fetch would spam the peer with a pointless Cancel.
    #[tokio::test]
    async fn a_completed_fetch_does_not_cancel() {
        let data = test_data(50_000);
        let obj = ObjId::of(&data);
        let size = data.len() as u64;
        // The canonical bao slice for the whole object: exactly what a real
        // serve_range streams and what write_slice verifies against.
        let ob = OutboardBytes::from_slice(&data);
        let ranges = vec![0..size];
        let mut slice = Vec::new();
        encode_slice(&data[..], &ob, &ranges, &mut slice).unwrap();

        let (a, b) = tokio::io::duplex(1 << 20);
        let (client, _client_in) = Conn::start(a, true);
        let (server, mut server_in) = Conn::start(b, false);

        // Server: answer the one GetRange with the slice, chunked into frames.
        let srv = server.clone();
        let server_task = tokio::spawn(async move {
            let inc = server_in.recv().await.expect("GetRange");
            assert!(matches!(inc.req, Req::GetRange { .. }));
            let stream = inc.stream;
            let mut off = 0usize;
            while off < slice.len() {
                let end = (off + 60_000).min(slice.len());
                let last = end == slice.len();
                srv.send(Frame {
                    stream,
                    body: FrameBody::Data { last, bytes: slice[off..end].to_vec() },
                })
                .await
                .unwrap();
                off = end;
            }
            stream
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        store.ensure_sparse(obj, Ns::Plain, size, 1).unwrap();

        let got = fetch_ranges(&client, &store, obj, size, &ranges, 0, 2).await.unwrap();
        assert!(got > 0, "fetch received and verified the slice");
        assert!(store.is_complete(obj).unwrap(), "the object completed locally");

        let stream = server_task.await.unwrap();
        // Any erroneous Cancel is emitted synchronously as fetch_ranges
        // returns; give it time to cross, then confirm none was sent.
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(!server.take_cancelled(stream), "a completed fetch must not cancel its stream");
    }

    /// A transfer that dies mid-slice must KEEP the groups that already
    /// verified: the encoded prefix a stalling peer managed to send is
    /// decoded and committed as it arrives, not discarded with the batch.
    /// (A 1 MiB batch over a slow onion circuit used to sit exactly on the
    /// deadline cliff and throw away every received byte on timeout.)
    #[tokio::test]
    async fn a_truncated_slice_keeps_its_verified_prefix() {
        let data = test_data(200_000);
        let obj = ObjId::of(&data);
        let size = data.len() as u64;
        let ob = OutboardBytes::from_slice(&data);
        let ranges = vec![0..size];
        let mut slice = Vec::new();
        encode_slice(&data[..], &ob, &ranges, &mut slice).unwrap();

        let (a, b) = tokio::io::duplex(1 << 20);
        let (client, _client_in) = Conn::start(a, true);
        let (server, mut server_in) = Conn::start(b, false);

        // Server: send HALF the slice, then go silent with the stream open.
        let half = slice.len() / 2;
        let srv = server.clone();
        tokio::spawn(async move {
            let inc = server_in.recv().await.expect("GetRange");
            let mut off = 0usize;
            while off < half {
                let end = (off + 50_000).min(half);
                let body = FrameBody::Data { last: false, bytes: slice[off..end].to_vec() };
                if srv.send(Frame { stream: inc.stream, body }).await.is_err() {
                    return;
                }
                off = end;
            }
            std::future::pending::<()>().await;
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        store.ensure_sparse(obj, Ns::Plain, size, 1).unwrap();

        // No terminal frame ever comes: abandon the fetch, exactly what the
        // scheduler's stall failure does to a batch.
        let fut = Box::pin(fetch_ranges(&client, &store, obj, size, &ranges, 0, 2));
        let abandoned = tokio::time::timeout(std::time::Duration::from_millis(500), fut).await;
        assert!(abandoned.is_err(), "the truncated fetch must not complete");

        // The detached decode drains and commits what verified; poll for it.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let present = loop {
            let bits = store.present_bits(obj).unwrap();
            if !bits.is_empty() {
                break bits;
            }
            assert!(std::time::Instant::now() < deadline, "no partial group was committed");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        assert!(!store.is_complete(obj).unwrap(), "only a prefix arrived");
        assert!(present.contains(0), "the committed prefix starts at group 0");
        let g = epix_blob::bitfield::GROUP_BYTES as usize;
        let got = store.read_range(obj, 0, g as u64, 3).unwrap();
        assert_eq!(got, data[..g], "committed prefix bytes verify and read back");
    }

    /// An empty non-terminal Data frame adds no bytes, so the byte cap can
    /// never trip on it: a peer could send them forever and keep the fetch
    /// alive. The honest server never emits one, so it must be rejected.
    #[tokio::test]
    async fn an_empty_non_terminal_data_frame_is_rejected() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _client_in) = Conn::start(a, true);
        let (server, mut server_in) = Conn::start(b, false);

        let srv = server.clone();
        tokio::spawn(async move {
            let inc = server_in.recv().await.expect("server received the GetRange");
            let body = FrameBody::Data { last: false, bytes: vec![] };
            for _ in 0..4 {
                let frame = Frame { stream: inc.stream, body: body.clone() };
                if srv.send(frame).await.is_err() {
                    return;
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let obj = ObjId::of(b"empty-frames");
        let size = 1000u64;
        store.ensure_sparse(obj, Ns::Plain, size, 1).unwrap();

        let want = [0..size];
        let err = fetch_ranges(&client, &store, obj, size, &want, 0, 1).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        drop(server);
    }

    #[test]
    fn cancelled_get_many_holds_queued_insert_until_it_finishes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let data = test_data(1024);
        let id = ObjId::of(&data);
        runtime.block_on(async {
            // Occupy the only worker so the insert cannot start before cancellation.
            let (release, wait) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || wait.recv());
            let want = [id].into_iter().collect();
            let mut got = Default::default();
            let mut received = 0;
            let mut insert = Box::pin(store_many_items(
                &store, &want, vec![(id, data)], 1, &mut received, 1024, &mut got, None,
            ));
            tokio::select! {
                biased;
                _ = &mut insert => panic!("insert completed while the worker was busy"),
                _ = std::future::ready(()) => {}
            }
            drop(insert);
            assert!(!store.contains(id).unwrap());
            assert_eq!(
                store.delete_unowned(id).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            // Drain the single worker past the detached insert.
            tokio::task::spawn_blocking(|| {}).await.unwrap();
        });
        assert!(store.delete_unowned(id).unwrap());
        assert!(!store.contains(id).unwrap());
    }

    /// A GetMany answer may only carry blobs we asked for. An unrequested
    /// blob still hashes to its own id, so insert_bytes would accept it and
    /// fsync attacker-chosen bytes into the slab.
    #[tokio::test]
    async fn fetch_many_ignores_blobs_it_did_not_request() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _client_in) = Conn::start(a, true);
        let (server, mut server_in) = Conn::start(b, false);

        let wanted = test_data(1024);
        let junk = test_data(2048);
        let want_id = ObjId::of(&wanted);
        let junk_id = ObjId::of(&junk);

        let srv = server.clone();
        tokio::spawn(async move {
            let inc = server_in.recv().await.expect("server received the GetMany");
            let _ = srv
                .send(Frame {
                    stream: inc.stream,
                    body: FrameBody::Resp {
                        last: true,
                        resp: Resp::Many { items: vec![(want_id, wanted), (junk_id, junk)] },
                    },
                })
                .await;
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path()).unwrap());
        let (inserted, missing) = fetch_many(&client, &store, &[want_id], 3, None).await.unwrap();
        assert_eq!(inserted, 1, "only the requested blob counts");
        assert!(missing.is_empty(), "the requested blob arrived");
        assert!(store.contains(want_id).unwrap(), "the requested blob landed");
        assert!(!store.contains(junk_id).unwrap(), "an unrequested blob must never be stored");
        drop(server);
    }

    #[tokio::test]
    async fn recent_signed_limits_entries_and_frames_independently() {
        for (frames, per_frame) in [(1, 513), (3, 1), (2, 256)] {
            let (a, b) = tokio::io::duplex(1 << 16);
            let (client, _incoming) = Conn::start(a, true);
            let (server, mut incoming) = Conn::start(b, false);
            let respond = async {
                let inc = incoming.recv().await.unwrap();
                for n in 1..=frames {
                    let entries = vec![("content.json".to_owned(), 42, 100); per_frame];
                    server.send(Frame {
                        stream: inc.stream,
                        body: FrameBody::Resp {
                            last: n == frames,
                            resp: Resp::SignedList { entries },
                        },
                    }).await.unwrap();
                }
            };
            let (answer, ()) = tokio::join!(recent_signed(&client, "1Abc", 41), respond);
            if frames == 2 {
                assert_eq!(answer.unwrap().len(), 512);
            } else {
                assert_eq!(answer.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
            }
        }
    }

    /// The peer decides when a streamed list ends, so a peer that never
    /// sets `last` must not be able to grow our accumulator without bound.
    #[tokio::test]
    async fn an_endless_signed_list_is_cut_off() {
        const PER_FRAME: usize = 10_000;

        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _client_in) = Conn::start(a, true);
        let (server, mut server_in) = Conn::start(b, false);

        let srv = server.clone();
        tokio::spawn(async move {
            let inc = server_in.recv().await.expect("server received the ListSigned");
            // Just past MAX_LIST_ENTRIES, every frame non-terminal.
            for _ in 0..(MAX_LIST_ENTRIES / PER_FRAME + 1) {
                let entries: Vec<(String, u64, u64)> =
                    (0..PER_FRAME).map(|_| (String::new(), 0, 0)).collect();
                let frame = Frame {
                    stream: inc.stream,
                    body: FrameBody::Resp { last: false, resp: Resp::SignedList { entries } },
                };
                if srv.send(frame).await.is_err() {
                    return;
                }
            }
        });

        let err = list_signed(&client, "1Abc", 0).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        drop(server);
    }

    #[tokio::test]
    async fn user_pages_reject_long_or_repeated_cursors_reordered_paths_and_excess_rows() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _incoming) = Conn::start(a, true);
        let (server, mut incoming) = Conn::start(b, false);
        let entry = |i| (format!("data/users/user{i:06}.epix/content.json"), 1, 700);
        let oversized = "z".repeat(USER_CURSOR_BYTES + 1);
        tokio::select! {
            result = list_users(&client, "forum.epix", &oversized) => {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
            }
            _ = incoming.recv() => panic!("oversize cursors must fail before transmission"),
        }
        for entries in [
            vec![entry(0)],
            vec![entry(2), entry(1)],
            vec![entry(1), entry(1)],
            vec![(oversized, 1, 700)],
            (1..=USER_PAGE_LIMIT + 1).map(entry).collect(),
        ] {
            let send = async {
                let request = incoming.recv().await.unwrap();
                server.respond(request.stream, Resp::SignedList { entries }).await.unwrap();
            };
            let cursor = entry(0).0;
            let (result, ()) = tokio::join!(list_users(&client, "forum.epix", &cursor), send);
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        }
    }

    /// A signed body larger than one frame arrives as several `Signed`
    /// frames and must reassemble byte-identically (see `serve_signed`).
    #[tokio::test]
    async fn a_chunked_signed_body_reassembles() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _client_in) = Conn::start(a, true);
        let (server, mut server_in) = Conn::start(b, false);

        let body = test_data(150_000);
        let expect = body.clone();
        let srv = server.clone();
        tokio::spawn(async move {
            let inc = server_in.recv().await.expect("server received the GetSigned");
            let mut off = 0usize;
            while off < body.len() {
                let end = (off + 60_000).min(body.len());
                let last = end == body.len();
                let frame = Frame {
                    stream: inc.stream,
                    body: FrameBody::Resp {
                        last,
                        resp: Resp::Signed { bytes: body[off..end].to_vec() },
                    },
                };
                if srv.send(frame).await.is_err() {
                    return;
                }
                off = end;
            }
        });

        let got = fetch_signed(&client, "1Abc", "content.json").await.unwrap();
        assert_eq!(got, expect, "every chunk survives reassembly");
        drop(server);
    }

    #[tokio::test]
    async fn root_freshness_accepts_only_one_terminal_proof() {
        let (a, b) = tokio::io::duplex(4096);
        let (client, _incoming) = Conn::start(a, true);
        let (server, mut incoming) = Conn::start(b, false);
        let len = crate::proof::LEN;
        for (last, size) in [(true, len), (true, len - 1), (true, len + 1), (false, len)] {
            let send = async {
                let inc = incoming.recv().await.unwrap();
                assert_eq!(inc.req, Req::RootFreshness { xite: "forum".into(), nonce: [8; 32] });
                let resp = Resp::Payload { bytes: vec![7; size] };
                let body = FrameBody::Resp { last, resp };
                server.send(Frame { stream: inc.stream, body }).await.unwrap();
            };
            let fetch = root_freshness(&client, "forum", [8; 32]);
            let (proof, ()) = tokio::join!(fetch, send);
            assert_eq!(proof, (last && size == len).then(|| vec![7; len]));
        }
    }

    #[tokio::test]
    async fn conditional_root_rejects_replays_echoes_and_mixed_frames() {
        use crate::msg::root_challenge;
        let (a, b) = tokio::io::duplex(4096);
        let (client, _incoming) = Conn::start(a, true);
        let (server, mut incoming) = Conn::start(b, false);
        let root = b"verified root";
        let mut previous = None;
        for case in ["match", "replay", "echo", "forged", "wrong site", "partial", "mixed"] {
            let send = async {
                let inc = incoming.recv().await.unwrap();
                let Req::CheckRoot { xite, nonce, check } = inc.req else {
                    panic!("expected conditional root check");
                };
                let (digest, expected) = root_challenge(&xite, &nonce, root);
                assert_eq!(digest, check);
                let proof = match case {
                    "match" => {
                        previous = Some((nonce, expected));
                        expected.into()
                    }
                    "replay" => {
                        let (prior_nonce, prior_proof) = previous.unwrap();
                        assert_ne!(nonce, prior_nonce);
                        prior_proof.into()
                    }
                    "echo" => check,
                    "forged" => [0; 32],
                    "wrong site" => root_challenge("other", &nonce, root).1.into(),
                    "partial" => expected.into(),
                    "mixed" => {
                        // Even an empty preceding chunk invalidates the proof.
                        let resp = Resp::Signed { bytes: Vec::new() };
                        let body = FrameBody::Resp { last: false, resp };
                        server.send(Frame { stream: inc.stream, body }).await.unwrap();
                        expected.into()
                    }
                    _ => unreachable!(),
                };
                let body = FrameBody::Resp {
                    last: case != "partial",
                    resp: Resp::RootMatch { proof },
                };
                server.send(Frame { stream: inc.stream, body }).await.unwrap();
            };
            let receive = check_root_bounded(&client, "forum", root, root.len());
            let (result, ()) = tokio::join!(receive, send);
            if case == "match" {
                assert_eq!(result.unwrap(), None);
            } else {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn ordinary_get_signed_rejects_unsolicited_root_proofs() {
        let (a, b) = tokio::io::duplex(4096);
        let (client, _incoming) = Conn::start(a, true);
        let (server, mut incoming) = Conn::start(b, false);
        let send = async {
            let inc = incoming.recv().await.unwrap();
            assert!(matches!(inc.req, Req::GetSigned { .. }));
            server.respond(inc.stream, Resp::RootMatch { proof: [0; 32] }).await.unwrap();
        };
        let receive = fetch_signed(&client, "forum", "content.json");
        let (result, ()) = tokio::join!(receive, send);
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn a_narrow_signed_reply_limit_applies_across_frames() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _incoming) = Conn::start(a, true);
        let (server, mut incoming) = Conn::start(b, false);
        let send = async {
            let inc = incoming.recv().await.unwrap();
            for last in [false, true] {
                let resp = Resp::Signed { bytes: vec![0; 512] };
                let body = FrameBody::Resp { last, resp };
                server.send(Frame { stream: inc.stream, body }).await.unwrap();
            }
        };
        let receive = fetch_signed_bounded(&client, "directory", "child/content.json", 1023);
        let (result, ()) = tokio::join!(receive, send);
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    /// The peer decides when a streamed body ends and `GetSigned` carries no
    /// size hint, so a peer that never sets `last` must not be able to grow
    /// our accumulator without bound.
    #[tokio::test]
    async fn an_endless_signed_body_is_cut_off() {
        const PER_FRAME: usize = 60_000;

        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _client_in) = Conn::start(a, true);
        let (server, mut server_in) = Conn::start(b, false);

        let srv = server.clone();
        tokio::spawn(async move {
            let inc = server_in.recv().await.expect("server received the GetSigned");
            // Just past MAX_SIGNED_BYTES, every frame non-terminal.
            for _ in 0..(MAX_SIGNED_BYTES / PER_FRAME + 1) {
                let frame = Frame {
                    stream: inc.stream,
                    body: FrameBody::Resp {
                        last: false,
                        resp: Resp::Signed { bytes: vec![0u8; PER_FRAME] },
                    },
                };
                if srv.send(frame).await.is_err() {
                    return;
                }
            }
        });

        let err = fetch_signed(&client, "1Abc", "content.json").await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        drop(server);
    }

    /// The server's serve-slots gate answers `Resp::Busy` before it looks at
    /// the request type, so EVERY decoder must read Busy as the refusal it
    /// is. A protocol error here would strike the peer for being busy.
    #[tokio::test]
    async fn a_busy_reply_to_any_request_reads_as_a_refusal() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _client_in) = Conn::start(a, true);
        let (server, mut server_in) = Conn::start(b, false);

        let srv = server.clone();
        tokio::spawn(async move {
            while let Some(inc) = server_in.recv().await {
                let frame = Frame {
                    stream: inc.stream,
                    body: FrameBody::Resp {
                        last: true,
                        resp: Resp::Busy { retry_after_ms: 2000 },
                    },
                };
                if srv.send(frame).await.is_err() {
                    return;
                }
            }
        });

        let err = fetch_bitfield(&client, ObjId::of(b"busy")).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::QuotaExceeded, "{err}");
        let hint = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<RetryAfter>())
            .expect("the typed hint survives the decode");
        assert_eq!(hint.0, std::time::Duration::from_millis(2000));

        let err = get_trackers(&client).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::QuotaExceeded, "{err}");

        let err = push_update(
            &client,
            "1Forum",
            "content.json",
            b"{}",
            1.0,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            PushUpdateError::Busy {
                retry_after: Some(delay),
                ..
            } if delay == std::time::Duration::from_secs(2)
        ));
        drop(server);
    }

    #[tokio::test]
    async fn update_busy_and_limit_stay_distinct() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (client, _client_in) = Conn::start(a, true);
        let (server, mut server_in) = Conn::start(b, false);

        let srv = server.clone();
        tokio::spawn(async move {
            let replies = [
                Resp::Err {
                    code: err::BUSY,
                    msg: "legacy busy".into(),
                },
                Resp::Err {
                    code: err::LIMIT,
                    msg: "hard limit".into(),
                },
            ];
            for response in replies {
                let inc = server_in.recv().await.expect("server received Update");
                srv.respond(inc.stream, response)
                    .await
                    .expect("server sent reply");
            }
        });

        let push = || {
            push_update(
                &client,
                "1Forum",
                "content.json",
                b"{}",
                1.0,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        };
        assert!(matches!(
            push().await.unwrap_err(),
            PushUpdateError::Busy {
                message,
                retry_after: None,
            } if message == "legacy busy"
        ));
        assert!(matches!(
            push().await.unwrap_err(),
            PushUpdateError::Refused(error)
                if error.kind() == std::io::ErrorKind::QuotaExceeded
                    && error.to_string().contains("hard limit")
        ));
        drop(server);
    }
}
