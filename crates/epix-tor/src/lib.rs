//! `epix-tor` - in-process Tor via Arti, on every platform (no sidecar).
//!
//! One [`Tor`] node owns a bootstrapped `arti-client` [`TorClient`] and
//! provides the three surfaces the plan calls for:
//!
//! - [`TorTransport`]: an [`epix_transport::Transport`] that dials `.onion`
//!   peers (and, for "route everything via Tor" mode, plain IP peers) through
//!   the Tor network. The wire protocol runs over it unchanged.
//! - [`Tor::launch_onion_service`]: hosts our fileserver as an onion service,
//!   yielding inbound peer streams to feed `epix_protocol::serve_stream` - so
//!   peers can reach us with zero direct-IP contact.
//! - [`Tor::serve_socks`]: a local SOCKS5 listener the browser shells point
//!   page traffic at, so xite/page fetches share the same Tor client.

use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataStream, TorClient};
use async_trait::async_trait;
use epix_core::{Error, PeerAddr, Result};
use epix_transport::{PeerStream, Transport};
use futures::StreamExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::RunningOnionService;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::tokio::TokioRustlsRuntime;

#[cfg(feature = "bridges")]
pub mod bridges;

#[cfg(target_os = "linux")]
mod storage;

/// Options for [`Tor::bootstrap`]. A struct so callers that do not use bridges
/// pass `&BootstrapOpts::default()` without cfg-forking on their side.
#[derive(Default)]
pub struct BootstrapOpts {
    /// Route the guard channel through a Snowflake bridge reached via a local
    /// IPtProxy SOCKS port: `(arti bridge line, socks_port)`. Present only under
    /// the `bridges` feature; `None` means dial relays directly, as normal.
    #[cfg(feature = "bridges")]
    pub bridge: Option<(String, u16)>,
}

/// How much of our traffic rides Tor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TorMode {
    /// Tor off: `.onion` peers are unreachable.
    Disable,
    /// Dial `.onion` peers via Tor, everything else direct. Host an onion
    /// service so Tor-only peers can reach us.
    Enable,
    /// Route ALL peer traffic through Tor (EpixNet `--tor always`).
    #[default]
    Always,
}

impl TorMode {
    /// Parse the EpixNet config value (`disable` / `enable` / `always`).
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "disable" | "disabled" | "false" | "off" => TorMode::Disable,
            "enable" | "enabled" | "true" | "on" => TorMode::Enable,
            _ => TorMode::Always,
        }
    }
}

/// A bootstrapped in-process Tor node (Arti). Cheap to clone.
#[derive(Clone)]
pub struct Tor {
    client: Arc<TorClient<TokioRustlsRuntime>>,
}

/// The onion service's ed25519 identity key, for proving onion ownership to
/// trackers (Bootstrapper's `onion_sign_this` challenge). Loaded from the
/// Arti keystore where [`Tor::launch_onion_service`] persists it.
pub struct OnionKey {
    /// Tor's expanded secret key: 32-byte scalar `a` + 32-byte hash prefix.
    expanded: [u8; 64],
    /// The identity public key - the same 32 bytes the `.onion` address encodes.
    public: [u8; 32],
}

impl OnionKey {
    /// Load the identity key of the onion service `nickname` from the Arti
    /// keystore under `data_dir` (same layout [`Tor::bootstrap`] uses). The
    /// key file is an OpenSSH envelope holding a 64-byte
    /// `ed25519-expanded@spec.torproject.org` private key.
    pub fn load(data_dir: &Path, nickname: &str) -> Result<Self> {
        let path = data_dir
            .join("tor")
            .join("state")
            .join("keystore")
            .join("hss")
            .join(nickname)
            .join("ks_hs_id.ed25519_expanded_private");
        let pem = std::fs::read_to_string(&path)
            .map_err(|e| Error::Protocol(format!("onion key {}: {e}", path.display())))?;
        let b64: String =
            pem.lines().filter(|l| !l.starts_with("-----")).collect::<Vec<_>>().join("");
        let blob = base64_decode(&b64)
            .ok_or_else(|| Error::Protocol("onion key: bad base64".into()))?;
        parse_openssh_ed25519_expanded(&blob)
            .ok_or_else(|| Error::Protocol("onion key: unexpected OpenSSH structure".into()))
    }

    /// The 32-byte identity public key (what the `.onion` address encodes).
    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// Standard Ed25519 signature over `msg`, verifiable against
    /// [`Self::public_key`]. Expanded-key path (Tor keys have no seed):
    /// `r = H(prefix || msg)`, `S = r + H(R || A || msg) * a`.
    ///
    /// Built directly on curve25519 - `ed25519_dalek`'s hazmat
    /// `ExpandedSecretKey` re-clamps the scalar half, but Arti stores hs
    /// identity keys as uniform reduced scalars (low bits set, bit 254
    /// clear), so clamping silently swaps in a different key and every
    /// signature fails verification.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        use curve25519_dalek::{EdwardsPoint, Scalar};
        use sha2::{Digest, Sha512};
        let scalar_bytes: [u8; 32] = self.expanded[..32].try_into().expect("split");
        let a = Scalar::from_bytes_mod_order(scalar_bytes);
        let prefix = &self.expanded[32..];
        let r = Scalar::from_hash(Sha512::new().chain_update(prefix).chain_update(msg));
        let big_r = EdwardsPoint::mul_base(&r).compress();
        let k = Scalar::from_hash(
            Sha512::new()
                .chain_update(big_r.as_bytes())
                .chain_update(self.public)
                .chain_update(msg),
        );
        let s = k * a + r;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(big_r.as_bytes());
        sig[32..].copy_from_slice(&s.to_bytes());
        sig
    }
}

/// Minimal base64 (standard alphabet) decoder - avoids a dependency for one
/// keystore file read.
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        if c == b'=' || c == b'\n' || c == b'\r' {
            continue;
        }
        let v = ALPHA.iter().position(|&a| a == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Pull the 64-byte expanded private key + 32-byte public key out of Arti's
/// `openssh-key-v1` envelope (algorithm `ed25519-expanded@spec.torproject.org`).
fn parse_openssh_ed25519_expanded(blob: &[u8]) -> Option<OnionKey> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    let rest = blob.strip_prefix(MAGIC)?;
    let mut off = 0;
    let rd = |off: &mut usize| -> Option<&[u8]> {
        let n = u32::from_be_bytes(rest.get(*off..*off + 4)?.try_into().ok()?) as usize;
        let s = rest.get(*off + 4..*off + 4 + n)?;
        *off += 4 + n;
        Some(s)
    };
    let cipher = rd(&mut off)?;
    if cipher != b"none" {
        return None; // encrypted keystores are not supported
    }
    rd(&mut off)?; // kdf name
    rd(&mut off)?; // kdf options
    off += 4; // number of keys (always 1)
    rd(&mut off)?; // public key blob
    let private = rd(&mut off)?;
    // Private section: two check ints, then per-key algorithm/public/private.
    let mut poff = 8;
    let prd = |poff: &mut usize| -> Option<&[u8]> {
        let n = u32::from_be_bytes(private.get(*poff..*poff + 4)?.try_into().ok()?) as usize;
        let s = private.get(*poff + 4..*poff + 4 + n)?;
        *poff += 4 + n;
        Some(s)
    };
    let alg = prd(&mut poff)?;
    if alg != b"ed25519-expanded@spec.torproject.org" {
        return None;
    }
    let public: [u8; 32] = prd(&mut poff)?.try_into().ok()?;
    let expanded: [u8; 64] = prd(&mut poff)?.try_into().ok()?;
    Some(OnionKey { expanded, public })
}

/// Fraction of the judged guard population that must be disabled before the
/// sample counts as poisoned (see [`clear_poisoned_guard_state`]).
///
/// Deliberately near-total, because a mostly-disabled confirmed set is NOT by
/// itself a broken Tor. Measured on one node: a confirmed set 85.0% disabled
/// (17/20, three usable) was carrying 13 live connections with both overlays
/// reachable, while a set 93.3% disabled (42/45 - also three usable) belonged
/// to a node whose onion dials were all failing. The shapes barely differ, so
/// this file is a weak proxy for health and the threshold has to sit where it
/// cannot fire on a sample that still works. Degraded-but-alive is the
/// behavioural watchdog's job (it probes and then calls
/// [`reset_guard_state`]); this cleaner only catches the sample arti would
/// reject outright, which no probe can recover from because nothing resamples.
///
/// Erring toward keeping the sample is the safe direction: guard pinning is an
/// anonymity property, and discarding it hands a fresh set of entry nodes a
/// view of this client's traffic. A false negative costs reachability the
/// watchdog can still repair; a false positive silently spends anonymity on
/// every boot.
const GUARD_POISON_DISABLED_RATIO: f64 = 0.95;

/// Recover from a poisoned persisted guard sample.
///
/// Arti persists its guard sample in `<state>/state/guards.json` and marks
/// guards disabled after too many "indeterminate" circuit failures - which a
/// laptop accumulates by sleeping mid-circuit. Once too much of the sample is
/// disabled, no circuit can be built: each start "bootstraps" from the
/// directory cache, then rejects the whole sample (`No usable guards`, 0
/// accepted) and every dial fails, while nothing ever resamples. The node looks
/// healthy (bootstrapped, onion service registered) but is mute.
///
/// It does not take ALL guards disabled to reach this. A real-world poison is
/// ~95% disabled with the few survivors transiently unreachable, so arti
/// rejects every guard while a strict all-disabled test never fires. Detect the
/// broader condition - a population that is overwhelmingly disabled - and
/// delete the file so bootstrap draws a fresh sample. It holds only resumable
/// network state; onion-service keys live elsewhere (`hss/`, `keystore/`), so
/// the node's onion address is unaffected. Any parse surprise (format change,
/// missing fields) leaves the file alone.
///
/// The population judged is the CONFIRMED guards, not the whole sample. Arti
/// builds circuits through guards it has confirmed, falling back to the
/// unconfirmed remainder only to grow that set, so the confirmed guards are the
/// ones whose health decides whether Tor works. Judging the whole sample hides
/// the failure behind guards that were never used: an observed dead node sat at
/// 43/60 disabled overall (0.72, under the threshold, so this never fired) while
/// 42 of its 45 CONFIRMED guards were disabled (0.93) - three usable confirmed
/// guards left, every onion dial failing, and the boot cleaner silent through
/// every restart. Fall back to the whole sample when nothing is confirmed yet
/// (a fresh node), which is also the shape the unit tests build.
fn clear_poisoned_guard_state(state_dir: &Path) {
    let path = state_dir.join("state").join("guards.json");
    let Ok(bytes) = std::fs::read(&path) else { return };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return };
    let Some(default) = v.get("default") else { return };
    let Some(guards) = default.get("guards").and_then(|g| g.as_array()) else { return };
    if guards.is_empty() {
        return;
    }
    let is_disabled =
        |g: &serde_json::Value| g.get("disabled").is_some_and(|d| !d.is_null());
    // Identity of a guard entry / confirmed entry, for matching one against the
    // other. Both carry the same `{ed25519, rsa}` id object.
    let ident = |id: Option<&serde_json::Value>| {
        id.and_then(|i| i.get("ed25519")).and_then(|v| v.as_str()).map(str::to_string)
    };
    let confirmed: std::collections::HashSet<String> = default
        .get("confirmed")
        .and_then(|c| c.as_array())
        .map(|list| list.iter().filter_map(|c| ident(Some(c))).collect())
        .unwrap_or_default();
    // Judge the confirmed guards when arti has confirmed any we can match;
    // otherwise the whole sample.
    let judged: Vec<&serde_json::Value> = guards
        .iter()
        .filter(|g| ident(g.get("id")).is_some_and(|id| confirmed.contains(&id)))
        .collect();
    let (population, judged_label) = if judged.is_empty() {
        (guards.iter().collect::<Vec<_>>(), "sampled")
    } else {
        (judged, "confirmed")
    };
    let disabled = population.iter().filter(|g| is_disabled(g)).count();
    let poisoned = disabled as f64 >= population.len() as f64 * GUARD_POISON_DISABLED_RATIO;
    if poisoned && std::fs::remove_file(&path).is_ok() {
        // Drop the circuit-timeout estimates with the sample, exactly as
        // `reset_guard_state` does. They were measured through the guards being
        // discarded, so keeping them starts the fresh sample on timings learned
        // from failing circuits - and a too-tight timeout marks good circuits
        // failed, which is how a sample gets disabled in the first place.
        let timeouts = state_dir.join("state").join("circuit_timeouts.json");
        match std::fs::remove_file(&timeouts) {
            Ok(()) | Err(_) => {}
        }
        tracing::warn!(
            "tor: cleared poisoned guard state ({disabled}/{} {judged_label} guards disabled); \
             a fresh sample will be drawn",
            population.len()
        );
    }
}

/// Drop the persisted guard sample and circuit-timeout estimates unconditionally,
/// so the next [`Tor::bootstrap`] draws a fresh sample.
///
/// [`clear_poisoned_guard_state`] only fires when the *persisted* sample already
/// looks poisoned, which misses the case this exists for: a sample that rots
/// while the node runs. Arti keeps guard state in memory and flushes it lazily,
/// so a live poisoning ("N% of circuits died under mysterious circumstances" ->
/// guards disabled one by one -> every onion dial and our own descriptor upload
/// time out) need not be visible on disk at all. The runtime health watchdog
/// detects that behaviourally and calls this before re-bootstrapping.
///
/// Only resumable network state is removed. Onion-service keys live under
/// `hss/` and `keystore/`, which are untouched, so the node keeps its `.onion`
/// address across a reset.
pub fn reset_guard_state(data_dir: &Path) -> bool {
    let state = data_dir.join("tor").join("state").join("state");
    let mut cleared = false;
    for name in ["guards.json", "circuit_timeouts.json"] {
        let path = state.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => cleared = true,
            // Nothing to clear is a normal outcome, not a failure.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!("tor: could not clear {}: {e}", path.display()),
        }
    }
    cleared
}

/// Arti's configuration with its state and cache under `<data>/tor`.
fn tor_config_builder(data_dir: &Path) -> TorClientConfigBuilder {
    let tor_dir = data_dir.join("tor");
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut builder =
        TorClientConfigBuilder::from_directories(tor_dir.join("state"), tor_dir.join("cache"));
    // On Windows, fs-mistrust checks no owners or permissions. It only stats
    // every step of the path and requires a directory, starting with the bare
    // volume (`\\?\E:`). It skips that volume only when the stat fails the way
    // NTFS, exFAT and FAT32 fail it, so a drive whose driver answers
    // differently can stop Tor with "problem with filesystem permissions".
    // Turning the checks off skips that walk and still requires the final
    // folder to be a directory.
    #[cfg(windows)]
    builder.storage().permissions().dangerously_trust_everyone();
    builder
}

/// Arti's top-level message hides the path and OS error behind a local
/// failure, so append each cause it does not already contain.
fn error_with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.contains(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

/// Arti can report a complete directory while bootstrap is still pending.
/// Only the outcome of the bootstrap future determines readiness.
fn bootstrap_percent(fraction: f32) -> u8 {
    ((fraction * 100.0).round() as u8).min(99)
}

/// Only the bootstrap result can signal readiness. A closed status stream or a
/// full directory estimate still leaves the client waiting for that result.
async fn observe_bootstrap<T>(
    boot: impl std::future::Future<Output = T>,
    mut events: impl futures::Stream<Item = f32> + Unpin,
    mut progress: impl FnMut(u8),
) -> T {
    let mut last = None;
    tokio::pin!(boot);
    loop {
        tokio::select! {
            biased;
            result = &mut boot => return result,
            Some(fraction) = events.next() => {
                let percent = bootstrap_percent(fraction);
                if last != Some(percent) {
                    last = Some(percent);
                    progress(percent);
                }
            }
        }
    }
}

impl Tor {
    /// Bootstrap a Tor client, keeping its state + directory cache under
    /// `data_dir` (`<data>/tor/state`, `<data>/tor/cache`) so later starts
    /// are fast. Returns once the client is usable.
    pub async fn bootstrap(data_dir: &Path, opts: &BootstrapOpts) -> Result<Self> {
        Self::bootstrap_with_progress(data_dir, opts, |_| {}).await
    }

    /// Report changes in Arti's estimated bootstrap percentage (0 through 99).
    /// The estimate can fall if connectivity changes. A successful return
    /// signals completion. The callback runs in the caller's task.
    pub async fn bootstrap_with_progress(
        data_dir: &Path,
        opts: &BootstrapOpts,
        progress: impl FnMut(u8),
    ) -> Result<Self> {
        // `opts` is only read under the `bridges` feature.
        #[cfg(not(feature = "bridges"))]
        let _ = opts;
        epix_tls::install_provider();
        // Arti's directory cache is a SQLite database with the default journal,
        // which a network share can fail to recreate after a commit.
        if let Err(error) = epix_db::install_share_journal_policy() {
            tracing::warn!("tor: {error}");
        }
        let tor_dir = data_dir.join("tor");
        let state = tor_dir.join("state");
        // `mut` is only needed under the `bridges` feature (apply_bridge below).
        #[cfg_attr(not(feature = "bridges"), allow(unused_mut))]
        let mut builder = tor_config_builder(data_dir);
        // Route the guard channel through Snowflake when a bridge is configured
        // (censored networks); otherwise arti dials relays directly as before.
        #[cfg(feature = "bridges")]
        if let Some((bridge_line, socks_port)) = &opts.bridge {
            bridges::apply_bridge(&mut builder, bridge_line, *socks_port)?;
        }
        let config = builder
            .build()
            .map_err(|e| Error::Protocol(format!("tor config: {e}")))?;
        #[cfg(target_os = "linux")]
        for name in ["state", "cache"] {
            storage::secure_existing_directory(config.fs_mistrust(), &tor_dir, name)?;
        }
        clear_poisoned_guard_state(&state);
        Self::bootstrap_client(config, progress).await
    }

    async fn bootstrap_client(
        config: arti_client::TorClientConfig,
        progress: impl FnMut(u8),
    ) -> Result<Self> {
        let runtime = TokioRustlsRuntime::current()?;
        let boot_error = |e: arti_client::Error| {
            Error::Protocol(format!("tor bootstrap: {}", error_with_causes(&e)))
        };
        let client = TorClient::with_runtime(runtime)
            .config(config)
            .create_unbootstrapped_async()
            .await
            .map_err(boot_error)?;
        // Subscribe before starting bootstrap. Cancelling this task drops
        // the bootstrap future and its observer together.
        let events = client.bootstrap_events().map(|status| status.as_frac());
        observe_bootstrap(client.bootstrap(), events, progress).await.map_err(boot_error)?;
        Ok(Self { client })
    }

    /// Reconfigure the live client to start (or stop) routing its guard channel
    /// through a Snowflake bridge, with no restart and no second client.
    /// `Some((line, socks_port))` installs the bridge + unmanaged PT transport;
    /// `None` returns to direct guards. Arti retires the affected circuits so new
    /// ones build over the new path, while the onion service and SOCKS listener
    /// keep running on the same client.
    #[cfg(feature = "bridges")]
    pub fn reconfigure_bridge(&self, data_dir: &Path, bridge: Option<(String, u16)>) -> Result<()> {
        let mut builder = tor_config_builder(data_dir);
        if let Some((line, port)) = &bridge {
            bridges::apply_bridge(&mut builder, line, *port)?;
        }
        let config = builder.build().map_err(|e| Error::Protocol(format!("tor config: {e}")))?;
        self.client
            .reconfigure(&config, arti_client::config::Reconfigure::WarnOnFailures)
            .map_err(|e| Error::Protocol(format!("tor reconfigure: {e}")))?;
        Ok(())
    }

    /// The peer transport over this Tor client. With `route_all`, plain IP
    /// peers are dialed through Tor too (`--tor always`); otherwise only
    /// `.onion` peers use it.
    pub fn transport(&self, route_all: bool) -> TorTransport {
        TorTransport { client: self.client.clone(), route_all }
    }

    /// Probe whether onion traffic actually works right now, by opening a
    /// circuit to our *own* onion service and closing it again.
    ///
    /// This is the health signal the guard watchdog runs on. It is deliberately
    /// end-to-end: reaching our own service exercises descriptor publication,
    /// descriptor lookup, rendezvous and circuit construction - the exact chain
    /// that dies when the guard sample rots, and the exact chain a peer must
    /// traverse to fetch content from us. A node whose guards have gone bad
    /// still reports "bootstrapped" and still builds ordinary exit circuits, so
    /// nothing cheaper distinguishes healthy from mute.
    ///
    /// Self-dialling keeps the check private: no third party is contacted, and
    /// the peer handler drops the probe stream as soon as it closes without a
    /// handshake. `false` means "no onion circuit within `timeout`".
    pub async fn onion_reachable(&self, host: &str, port: u16, timeout: Duration) -> bool {
        let target = format!("{host}.onion");
        match tokio::time::timeout(timeout, self.client.connect((target.as_str(), port))).await {
            Ok(Ok(_stream)) => true,
            Ok(Err(e)) => {
                tracing::debug!("tor: onion self-probe failed: {e}");
                false
            }
            Err(_) => {
                tracing::debug!("tor: onion self-probe timed out after {timeout:?}");
                false
            }
        }
    }

    /// Launch (or resume) the onion service `nickname`, accepting streams to
    /// `virt_port`. Returns the service handle, its `.onion` host (no suffix),
    /// and a receiver of accepted inbound peer streams, ready for
    /// `epix_protocol::serve_stream`. The key is generated on first launch and
    /// persisted in the Tor state dir, so the address is stable.
    pub fn launch_onion_service(
        &self,
        nickname: &str,
        virt_port: u16,
    ) -> Result<(Arc<RunningOnionService>, String, mpsc::Receiver<PeerStream>)> {
        let svc_config = OnionServiceConfigBuilder::default()
            .nickname(
                nickname
                    .parse()
                    .map_err(|e| Error::Protocol(format!("onion nickname: {e}")))?,
            )
            .build()
            .map_err(|e| Error::Protocol(format!("onion config: {e}")))?;
        let (service, rend_requests) = self
            .client
            .launch_onion_service(svc_config)
            .map_err(|e| Error::Protocol(format!("onion launch: {e}")))?
            .ok_or_else(|| {
                Error::Protocol("onion services unavailable in this Tor client".into())
            })?;
        let onion_host = service
            .onion_address()
            .map(|id| {
                // HsId displays as `<56 chars>.onion`; peers exchange the bare host.
                use safelog::DisplayRedacted;
                id.display_unredacted().to_string().trim_end_matches(".onion").to_string()
            })
            .ok_or_else(|| Error::Protocol("onion service has no address yet".into()))?;

        let (tx, rx) = mpsc::channel::<PeerStream>(16);
        tokio::spawn(async move {
            let mut stream_requests =
                Box::pin(tor_hsservice::handle_rend_requests(rend_requests));
            while let Some(request) = stream_requests.next().await {
                let ok_port = matches!(
                    request.request(),
                    IncomingStreamRequest::Begin(begin) if begin.port() == virt_port
                );
                if !ok_port {
                    let _ = request.shutdown_circuit();
                    continue;
                }
                match request.accept(Connected::new_empty()).await {
                    Ok(stream) => {
                        if tx.send(Box::pin(stream)).await.is_err() {
                            break; // receiver dropped: stop accepting
                        }
                    }
                    Err(e) => tracing::debug!("onion accept failed: {e}"),
                }
            }
        });
        Ok((service, onion_host, rx))
    }

    /// Serve SOCKS5 (no auth, CONNECT only) on `listener`, dialing every
    /// request through this Tor client. This is the listener the browser
    /// shells route page traffic to. Runs until the listener errors.
    pub async fn serve_socks(&self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (sock, _) = listener.accept().await?;
            let client = self.client.clone();
            tokio::spawn(async move {
                if let Err(e) = socks5_handle(client, sock).await {
                    tracing::debug!("socks connection ended: {e}");
                }
            });
        }
    }

    /// Serve one accepted connection through this Tor client. The caller owns
    /// listener lifetime, connection limits and cancellation during recovery.
    pub async fn serve_socks_connection(&self, stream: TcpStream) -> std::io::Result<()> {
        socks5_handle(self.client.clone(), stream).await
    }
}

/// One SOCKS5 CONNECT exchange, then a bidirectional copy over Tor.
async fn socks5_handle(
    client: Arc<TorClient<TokioRustlsRuntime>>,
    mut sock: TcpStream,
) -> std::io::Result<()> {
    use std::io::{Error as IoError, ErrorKind};
    let err = |m: &str| IoError::new(ErrorKind::InvalidData, m.to_string());

    // Greeting: VER NMETHODS METHODS…; we only offer NO AUTH (0x00).
    let mut head = [0u8; 2];
    sock.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(err("not socks5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    sock.read_exact(&mut methods).await?;
    sock.write_all(&[0x05, 0x00]).await?;

    // Request: VER CMD RSV ATYP DST.ADDR DST.PORT - CONNECT only.
    let mut req = [0u8; 4];
    sock.read_exact(&mut req).await?;
    if req[1] != 0x01 {
        // Command not supported.
        sock.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Err(err("socks command not supported"));
    }
    let host = match req[3] {
        0x01 => {
            let mut a = [0u8; 4];
            sock.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            sock.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| err("bad domain"))?
        }
        0x04 => {
            let mut a = [0u8; 16];
            sock.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => return Err(err("bad addr type")),
    };
    let mut port_b = [0u8; 2];
    sock.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    match client.connect((host.as_str(), port)).await {
        Ok(mut tor_stream) => {
            // Success reply; BND fields are irrelevant to clients.
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut tor_stream).await;
            Ok(())
        }
        Err(e) => {
            sock.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            Err(IoError::other(format!("tor connect {host}:{port}: {e}")))
        }
    }
}

/// [`Transport`] impl that dials peers through Tor.
#[derive(Clone)]
pub struct TorTransport {
    client: Arc<TorClient<TokioRustlsRuntime>>,
    /// Dial plain IP peers via Tor too (`--tor always`).
    route_all: bool,
}

/// Lanes we hand out isolation tokens for. Beyond this a lane reuses the
/// last token, so a caller asking for absurd parallelism degrades to sharing
/// rather than building an unbounded number of circuits.
const MAX_ISOLATED_LANES: usize = 8;

/// One stable isolation token per lane index.
///
/// Arti shares a circuit between streams whose isolation matches, so without
/// a token every stream to a peer rides the ONE circuit and inherits its
/// window-limited throughput. A token per lane splits them onto separate
/// circuits. The tokens are process-wide and created once, so a lane's
/// circuit is reused across redials to the same peer instead of building a
/// fresh one each time - the churn that costs guards. Tokens are per lane and
/// not per peer because two different onions never share a circuit anyway.
fn lane_isolation(lane: u8) -> arti_client::IsolationToken {
    static TOKENS: std::sync::OnceLock<Vec<arti_client::IsolationToken>> =
        std::sync::OnceLock::new();
    let tokens = TOKENS.get_or_init(|| {
        (0..MAX_ISOLATED_LANES).map(|_| arti_client::IsolationToken::new()).collect()
    });
    tokens[(lane as usize).min(MAX_ISOLATED_LANES - 1)]
}

/// Stream preferences for `lane`: lane 0 keeps arti's default (shared with
/// the control RPCs), higher lanes get their own circuit.
fn lane_prefs(lane: u8) -> arti_client::StreamPrefs {
    let mut prefs = arti_client::StreamPrefs::new();
    if lane > 0 {
        prefs.set_isolation(lane_isolation(lane));
    }
    prefs
}

#[async_trait]
impl Transport for TorTransport {
    fn scheme(&self) -> &'static str {
        "tor"
    }

    async fn resolve_host(&self, host: &str) -> Result<Vec<std::net::IpAddr>> {
        self.client
            .resolve(host)
            .await
            .map_err(|e| Error::Protocol(format!("Tor DNS lookup failed: {e}")))
    }

    async fn dial(&self, addr: &PeerAddr) -> Result<PeerStream> {
        self.dial_lane(addr, 0).await
    }

    async fn dial_lane(&self, addr: &PeerAddr, lane: u8) -> Result<PeerStream> {
        let mut prefs = lane_prefs(lane);
        // A pinned AAAA address needs an exit whose policy permits IPv6.
        if matches!(addr, PeerAddr::Ip(sa) if sa.is_ipv6()) {
            prefs.ipv6_only();
        }
        let stream: DataStream = match addr {
            PeerAddr::Onion { host, port } => self
                .client
                .connect_with_prefs((format!("{host}.onion").as_str(), *port), &prefs)
                .await
                .map_err(|e| Error::Protocol(format!("tor connect {host}.onion:{port}: {e}")))?,
            PeerAddr::Ip(sa) if self.route_all => self
                .client
                .connect_with_prefs((sa.ip().to_string().as_str(), sa.port()), &prefs)
                .await
                .map_err(|e| Error::Protocol(format!("tor connect {sa}: {e}")))?,
            PeerAddr::Ip(_) => {
                return Err(Error::Protocol(
                    "TorTransport dials IP peers only in route-all mode".into(),
                ))
            }
            other => {
                return Err(Error::Protocol(format!(
                    "TorTransport cannot dial a `{}` peer",
                    other.scheme()
                )))
            }
        };
        Ok(Box::pin(stream))
    }
}

/// A transport that routes each dial by peer type: `.onion` via Tor (when
/// available), IP via TCP - or everything via Tor in [`TorMode::Always`].
/// This is the transport the node runs on once Tor is wired in.
pub struct MixedTransport {
    tcp: epix_transport::TcpTransport,
    tor: Option<TorTransport>,
    mode: TorMode,
}

impl MixedTransport {
    pub fn new(tor: Option<TorTransport>, mode: TorMode) -> Self {
        Self { tcp: epix_transport::TcpTransport, tor, mode }
    }
}

#[async_trait]
impl Transport for MixedTransport {
    fn scheme(&self) -> &'static str {
        "mixed"
    }

    async fn dial(&self, addr: &PeerAddr) -> Result<PeerStream> {
        self.dial_lane(addr, 0).await
    }

    async fn dial_lane(&self, addr: &PeerAddr, lane: u8) -> Result<PeerStream> {
        match (addr, &self.tor, self.mode) {
            // Tor-routed: every onion dial, and every dial in Always mode.
            // The lane rides through: only the Tor arms can honour it, which
            // is also the only place a second path buys anything.
            (PeerAddr::Onion { .. }, Some(tor), _) => tor.dial_lane(addr, lane).await,
            (_, Some(tor), TorMode::Always) => tor.dial_lane(addr, lane).await,
            (PeerAddr::Onion { .. }, None, _) => {
                Err(Error::Protocol("onion peer but Tor is disabled".into()))
            }
            // Always mode with no Tor transport (the startup or re-bootstrap
            // window) fails closed: never fall through to a clearnet dial that
            // would leak the real IP the mode exists to hide.
            (_, None, TorMode::Always) => {
                Err(Error::Protocol("Always mode: Tor is not routed yet".into()))
            }
            _ => self.tcp.dial(addr).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn storage_path_checks_are_off_only_on_windows() {
        let config = tor_config_builder(Path::new("data")).build().unwrap();
        let unchecked = fs_mistrust::Mistrust::new_dangerously_trust_everyone();
        assert_eq!(config.fs_mistrust() == &unchecked, cfg!(windows));
    }

    /// An error with an optional cause, shaped like Arti's reports.
    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<Layer>>);

    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|cause| cause as _)
        }
    }

    #[test]
    fn bootstrap_estimate_reserves_completion_for_success() {
        assert_eq!(bootstrap_percent(-0.1), 0);
        assert_eq!(bootstrap_percent(0.0), 0);
        assert_eq!(bootstrap_percent(0.377), 38);
        assert_eq!(bootstrap_percent(0.999), 99);
        assert_eq!(bootstrap_percent(1.0), 99);
    }

    #[tokio::test]
    async fn bootstrap_reports_distinct_estimates_and_waits_after_events_end() {
        let (finish, result) = tokio::sync::oneshot::channel();
        let mut reported = Vec::new();
        {
            let events = futures::stream::iter([0.0, 0.377, 0.38, 0.21, 0.999, 1.0]);
            let observed = observe_bootstrap(result, events, |p| reported.push(p));
            tokio::pin!(observed);
            // All estimates are ready, but the client has not finished.
            assert!(futures::poll!(&mut observed).is_pending());
            finish.send(()).unwrap();
            observed.await.unwrap();
        }
        assert_eq!(reported, [0, 38, 21, 99]);
    }

    #[tokio::test]
    async fn bootstrap_failure_takes_priority_over_queued_progress() {
        let boot = std::future::ready(Err::<(), _>("offline"));
        let events = futures::stream::iter([1.0]);
        let result = observe_bootstrap(boot, events, |_| panic!("stale progress")).await;
        assert_eq!(result, Err("offline"));
    }

    #[test]
    fn bootstrap_errors_show_the_causes_arti_hides() {
        let error = Layer(
            "tor: problem with filesystem permissions: Error while trying to access persistent state",
            Some(Box::new(Layer(
                "Error while trying to access persistent state",
                Some(Box::new(Layer(
                    "Problem accessing persistent state",
                    Some(Box::new(Layer(r#"Wrong type of file at "\\?\E:""#, None))),
                ))),
            ))),
        );
        assert_eq!(
            error_with_causes(&error),
            "tor: problem with filesystem permissions: Error while trying to access persistent \
             state: Problem accessing persistent state: Wrong type of file at \"\\\\?\\E:\""
        );
    }

    #[test]
    fn tor_mode_parses_epixnet_values() {
        assert_eq!(TorMode::parse("disable"), TorMode::Disable);
        assert_eq!(TorMode::parse("off"), TorMode::Disable);
        assert_eq!(TorMode::parse("enable"), TorMode::Enable);
        assert_eq!(TorMode::parse("Always"), TorMode::Always);
        assert_eq!(TorMode::parse(" ENABLED "), TorMode::Enable);
        assert_eq!(TorMode::default(), TorMode::Always);
        assert_eq!(TorMode::parse(""), TorMode::Always);
        assert_eq!(TorMode::parse("invalid"), TorMode::Always);
    }

    /// Build an `openssh-key-v1` envelope holding an expanded ed25519 key the
    /// way Arti's keystore writes them, load it through [`OnionKey::load`],
    /// and check the produced signature verifies against the identity pubkey
    /// with a stock Ed25519 verifier (what Bootstrapper trackers run).
    ///
    /// The scalar is a uniform reduced scalar that is deliberately NOT in
    /// clamped form - exactly how Arti stores hs identity keys. A signer
    /// that clamps (e.g. `ed25519_dalek`'s hazmat `ExpandedSecretKey`) would
    /// change the key and fail this test.
    #[test]
    fn onion_key_loads_and_signs_tracker_challenge() {
        use curve25519_dalek::{EdwardsPoint, Scalar};
        use ed25519_dalek::Verifier;

        // A deterministic "expanded" key with an Arti-style unclamped scalar.
        let scalar = Scalar::from_bytes_mod_order([7u8; 32]);
        let scalar_bytes = scalar.to_bytes();
        assert_ne!(scalar_bytes[0] & 7, 0, "test scalar must not look clamped");
        let mut expanded = [0u8; 64];
        expanded[..32].copy_from_slice(&scalar_bytes);
        expanded[32..].copy_from_slice(&[9u8; 32]); // hash prefix
        let public = EdwardsPoint::mul_base(&scalar).compress().to_bytes();

        let str32 = |b: &[u8]| {
            let mut v = (b.len() as u32).to_be_bytes().to_vec();
            v.extend_from_slice(b);
            v
        };
        let alg = b"ed25519-expanded@spec.torproject.org";
        // Private section: check ints, alg, public, private, no comment.
        let mut private = vec![0x11, 0x22, 0x33, 0x44, 0x11, 0x22, 0x33, 0x44];
        private.extend(str32(alg));
        private.extend(str32(&public));
        private.extend(str32(&expanded));
        private.extend(str32(b""));
        while private.len() % 8 != 0 {
            private.push(0);
        }
        let mut blob = b"openssh-key-v1\0".to_vec();
        blob.extend(str32(b"none")); // cipher
        blob.extend(str32(b"none")); // kdf
        blob.extend(str32(b"")); // kdf options
        blob.extend(1u32.to_be_bytes()); // key count
        let mut pub_blob = str32(alg);
        pub_blob.extend(str32(&public));
        blob.extend(str32(&pub_blob));
        blob.extend(str32(&private));

        // Base64-wrap into the PEM-style file Arti writes.
        const ALPHA: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in blob.chunks(3) {
            let mut buf = [0u8; 3];
            buf[..chunk.len()].copy_from_slice(chunk);
            let n = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]);
            for i in 0..=chunk.len() {
                b64.push(ALPHA[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
            for _ in chunk.len()..3 {
                b64.push('=');
            }
        }
        let pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{b64}\n-----END OPENSSH PRIVATE KEY-----\n"
        );

        let dir = tempfile::tempdir().unwrap();
        let key_dir = dir.path().join("tor/state/keystore/hss/epix");
        std::fs::create_dir_all(&key_dir).unwrap();
        std::fs::write(key_dir.join("ks_hs_id.ed25519_expanded_private"), pem).unwrap();

        let key = OnionKey::load(dir.path(), "epix").expect("load onion key");
        assert_eq!(key.public_key(), public);

        let msg = b"1783961332"; // tracker challenges are epoch-second strings
        let sig = key.sign(msg);
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&public).unwrap();
        vk.verify(msg, &ed25519_dalek::Signature::from_bytes(&sig))
            .expect("signature verifies against the identity pubkey");
    }

    /// Write a guards.json into `<state>/state/` shaped like arti's, with the
    /// given per-guard `disabled` values (JSON `null` = healthy).
    fn write_guards(state_dir: &Path, disabled: &[serde_json::Value]) -> std::path::PathBuf {
        write_guards_confirmed(state_dir, disabled, 0)
    }

    /// Like [`write_guards`], with the first `confirmed` guards listed in
    /// `default.confirmed` (arti's real shape: a confirmed entry repeats the
    /// guard's `{ed25519, rsa}` id). Ids are unique so the two lists can be
    /// matched against each other.
    fn write_guards_confirmed(
        state_dir: &Path,
        disabled: &[serde_json::Value],
        confirmed: usize,
    ) -> std::path::PathBuf {
        let dir = state_dir.join("state");
        std::fs::create_dir_all(&dir).unwrap();
        let id = |i: usize| serde_json::json!({"ed25519": format!("id{i}"), "rsa": format!("r{i}")});
        let guards: Vec<serde_json::Value> = disabled
            .iter()
            .enumerate()
            .map(|(i, d)| {
                serde_json::json!({
                    "id": id(i),
                    "orports": ["192.0.2.1:443"],
                    "disabled": d,
                })
            })
            .collect();
        let confirmed: Vec<serde_json::Value> =
            (0..confirmed.min(disabled.len())).map(id).collect();
        let doc = serde_json::json!({
            "default": {"guards": guards, "confirmed": confirmed},
            "restricted": {"guards": [], "confirmed": []},
        });
        let path = dir.join("guards.json");
        std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        path
    }

    /// A sample of `total` guards with `disabled` of them disabled.
    fn sample(total: usize, disabled: usize) -> Vec<serde_json::Value> {
        let bad = serde_json::json!({"type": "TooManyIndeterminateFailures"});
        (0..total).map(|i| if i < disabled { bad.clone() } else { serde_json::Value::Null }).collect()
    }

    #[test]
    fn poisoned_guard_state_is_cleared() {
        // All disabled.
        let dir = tempfile::tempdir().unwrap();
        let path = write_guards(dir.path(), &sample(2, 2));
        clear_poisoned_guard_state(dir.path());
        assert!(!path.exists(), "an all-disabled sample must be removed");

        // The real-world poison: a full sample almost entirely disabled, the
        // few survivors transiently down. A strict all-disabled test would miss
        // this; it is exactly the state that leaves Tor mute.
        let dir = tempfile::tempdir().unwrap();
        let path = write_guards(dir.path(), &sample(60, 57));
        clear_poisoned_guard_state(dir.path());
        assert!(!path.exists(), "a 95%-disabled sample must be removed");
    }

    #[test]
    fn poison_is_judged_on_the_confirmed_guards() {
        // Judging the whole sample hides poison behind guards arti never used:
        // 44/60 disabled overall is 0.73 and would be kept, but every one of
        // those disabled guards is confirmed - 44 of 45, 0.98 - so the guards
        // arti actually builds through are gone. The population choice, not the
        // threshold, is what catches this.
        let dir = tempfile::tempdir().unwrap();
        let path = write_guards_confirmed(dir.path(), &sample(60, 44), 45);
        clear_poisoned_guard_state(dir.path());
        assert!(!path.exists(), "a confirmed set that is 98% disabled must be removed");
    }

    #[test]
    fn a_degraded_but_working_confirmed_set_is_kept() {
        // Measured on a live node: 17 of 20 confirmed guards disabled (0.85,
        // three usable) while it carried 13 connections with Tor and I2P both
        // reachable. A node whose onion dials were all failing measured 42/45
        // (0.93, also three usable) - the shapes are nearly identical, so the
        // threshold has to sit above the working one. Clearing here would spend
        // the anonymity of guard pinning on a sample that was fine.
        let dir = tempfile::tempdir().unwrap();
        let path = write_guards_confirmed(dir.path(), &sample(20, 17), 20);
        clear_poisoned_guard_state(dir.path());
        assert!(path.exists(), "a confirmed set that still carries traffic must be kept");
    }

    #[test]
    fn clearing_poison_also_drops_the_circuit_timeout_estimates() {
        // They were measured through the guards being discarded; carrying them
        // into the fresh sample starts it on timings learned from failing
        // circuits.
        let dir = tempfile::tempdir().unwrap();
        let path = write_guards_confirmed(dir.path(), &sample(60, 60), 45);
        let timeouts = dir.path().join("state").join("circuit_timeouts.json");
        std::fs::write(&timeouts, b"{}").unwrap();
        clear_poisoned_guard_state(dir.path());
        assert!(!path.exists(), "the poisoned sample goes");
        assert!(!timeouts.exists(), "and so do the estimates measured through it");
    }

    #[test]
    fn healthy_confirmed_guards_survive_a_mostly_disabled_sample() {
        // The mirror case: the unconfirmed remainder has rotted, but every
        // confirmed guard still works. Tor is fine - keep the sample, and keep
        // the guard pinning that protects against traffic analysis.
        let dir = tempfile::tempdir().unwrap();
        let mut guards = sample(60, 0);
        for g in guards.iter_mut().skip(10) {
            *g = serde_json::json!({"type": "TooManyIndeterminateFailures"});
        }
        let path = write_guards_confirmed(dir.path(), &guards, 10);
        clear_poisoned_guard_state(dir.path());
        assert!(path.exists(), "healthy confirmed guards must not be thrown away");
    }

    #[test]
    fn healthy_and_mixed_guard_state_is_kept() {
        // All healthy.
        let dir = tempfile::tempdir().unwrap();
        let path = write_guards(dir.path(), &sample(2, 0));
        clear_poisoned_guard_state(dir.path());
        assert!(path.exists(), "a healthy sample stays");

        // One usable guard left in a tiny sample: arti can still build circuits.
        let dir = tempfile::tempdir().unwrap();
        let path = write_guards(dir.path(), &sample(2, 1));
        clear_poisoned_guard_state(dir.path());
        assert!(path.exists(), "a partly-usable sample stays");

        // Degraded but workable: two-thirds of a full sample disabled still
        // leaves ~20 usable guards, plenty for Tor - must not be thrown away.
        let dir = tempfile::tempdir().unwrap();
        let path = write_guards(dir.path(), &sample(60, 40));
        clear_poisoned_guard_state(dir.path());
        assert!(path.exists(), "a two-thirds-disabled sample stays");
    }

    #[test]
    fn missing_empty_or_malformed_guard_state_is_left_alone() {
        // Missing file: no panic.
        let dir = tempfile::tempdir().unwrap();
        clear_poisoned_guard_state(dir.path());

        // Empty sample: nothing to judge.
        let dir = tempfile::tempdir().unwrap();
        let path = write_guards(dir.path(), &[]);
        clear_poisoned_guard_state(dir.path());
        assert!(path.exists());

        // Unparseable / unexpected format: leave it for arti.
        let dir = tempfile::tempdir().unwrap();
        let sd = dir.path().join("state");
        std::fs::create_dir_all(&sd).unwrap();
        let path = sd.join("guards.json");
        std::fs::write(&path, b"not json").unwrap();
        clear_poisoned_guard_state(dir.path());
        assert!(path.exists());
    }

    #[tokio::test]
    async fn mixed_without_tor_dials_ip_direct_and_rejects_onion() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut b = [0u8; 2];
            sock.read_exact(&mut b).await.unwrap();
            sock.write_all(&b).await.unwrap();
        });

        let mixed = MixedTransport::new(None, TorMode::Disable);
        // IP peers go over plain TCP.
        let mut s = mixed.dial(&PeerAddr::Ip(addr)).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        let mut back = [0u8; 2];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hi");

        // Onion peers are unreachable without Tor.
        let onion = PeerAddr::Onion { host: "a".repeat(56), port: 26552 };
        match mixed.dial(&onion).await {
            Err(e) => assert!(format!("{e}").contains("Tor is disabled")),
            Ok(_) => panic!("onion dial should fail without Tor"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exit_dns_and_dials_require_tor_before_using_the_network() {
        epix_tls::install_provider();
        let dir = tempfile::tempdir().unwrap();
        let client = TorClient::with_runtime(TokioRustlsRuntime::current().unwrap())
            .config(tor_config_builder(dir.path()).build().unwrap())
            .bootstrap_behavior(arti_client::BootstrapBehavior::Manual)
            .create_unbootstrapped_async()
            .await
            .unwrap();
        let exit = Tor { client }.transport(true);

        // Arti recognizes numeric answers without a circuit. Both address
        // families still need a working exit before the transport can dial.
        for host in ["1.1.1.1", "2606:4700:4700::1111"] {
            let ip = host.parse::<std::net::IpAddr>().unwrap();
            assert_eq!(exit.resolve_host(host).await.unwrap(), [ip]);
            let peer = PeerAddr::Ip((ip, 443).into());
            assert!(matches!(exit.dial(&peer).await, Err(Error::Protocol(_))));
        }
        // A DNS name requires a circuit. A lookup failure must reach the
        // caller without a retry through the system resolver.
        let error = exit.resolve_host("www.example.org").await.unwrap_err();
        assert!(matches!(error, Error::Protocol(message) if message.starts_with("Tor DNS lookup failed")));
        assert!(exit.resolve_host("127.0.0.1").await.is_err());
    }

    /// The bootstrap watchdog drops a client that has no directory yet and
    /// builds a new one. The dropped client must release its directory cache
    /// lock, or the new client waits forever on "Another process is
    /// bootstrapping the directory". See vendor/arti/EPIXNET_PATCH.md.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_dropped_before_its_first_directory_frees_the_cache_lock() {
        epix_tls::install_provider();
        let dir = tempfile::tempdir().unwrap();
        // The only directory cache listens on a closed local port, so every
        // download fails and no traffic leaves the machine. A request in
        // flight holds the directory until its timeout, so keep that short.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let mut fallback = arti_client::config::dir::FallbackDir::builder();
        fallback.rsa_identity([23; 20].into()).ed_identity([99; 32].into()).orports().push(closed);
        let mut builder = tor_config_builder(dir.path());
        builder.tor_network().set_fallback_caches(vec![fallback]);
        builder.circuit_timing().request_timeout(Duration::from_secs(1));
        let config = builder.build().unwrap();
        let boot = Tor::bootstrap_client(config, |percent| assert!(percent < 100));
        let attempt = tokio::time::timeout(Duration::from_secs(5), boot).await;
        assert!(!matches!(attempt, Ok(Ok(_))), "bootstrapped without a directory cache");
        assert!(dir.path().join("tor/cache/dir.sqlite3").is_file(), "client did not open its cache");

        let lock = dir.path().join("tor").join("cache").join("dir.lock");
        for _ in 0..200 {
            if fslock_guard::LockFileGuard::try_lock(&lock).unwrap().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the dropped client still holds {}", lock.display());
    }

    /// Live-network test: bootstraps a real Tor client, dials a well-known
    /// onion service, and speaks enough HTTP to prove the circuit works.
    /// `cargo test -p epix-tor -- --ignored` (needs network + a few minutes).
    #[tokio::test]
    #[ignore]
    async fn live_bootstrap_and_onion_dial() {
        let dir = tempfile::tempdir().unwrap();
        let tor = Tor::bootstrap(dir.path(), &BootstrapOpts::default()).await.expect("bootstrap");
        // DuckDuckGo's v3 onion, port 80.
        let onion = PeerAddr::Onion {
            host: "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad".into(),
            port: 80,
        };
        let mut s = tor.transport(false).dial(&onion).await.expect("dial onion");
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {}.onion\r\nConnection: close\r\n\r\n",
            match &onion {
                PeerAddr::Onion { host, .. } => host.clone(),
                _ => unreachable!(),
            }
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        // Read whatever the onion service sends first; any bytes prove the
        // circuit carried an application-level response end to end.
        let mut buf = vec![0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "onion service returned no bytes");
        assert!(
            buf[..n].starts_with(b"HTTP/1."),
            "got: {:?}",
            String::from_utf8_lossy(&buf[..n])
        );
    }

    /// Live-network test: launch an onion service and connect back to
    /// ourselves through Tor (round-trip through the rendezvous protocol).
    #[tokio::test]
    #[ignore]
    async fn live_onion_service_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let tor = Tor::bootstrap(dir.path(), &BootstrapOpts::default()).await.expect("bootstrap");
        let (_svc, host, mut inbound) =
            tor.launch_onion_service("epix-test", 26552).expect("launch");
        assert_eq!(host.len(), 56, "v3 onion host: {host}");

        // Echo server on the onion side.
        tokio::spawn(async move {
            while let Some(mut stream) = inbound.recv().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 4];
                    stream.read_exact(&mut b).await?;
                    stream.write_all(&b).await?;
                    stream.flush().await
                });
            }
        });

        // Give the descriptor time to publish, then dial ourselves.
        let addr = PeerAddr::Onion { host, port: 26552 };
        let transport = tor.transport(false);
        let mut stream = None;
        for _ in 0..30 {
            match transport.dial(&addr).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_secs(10)).await,
            }
        }
        let mut s = stream.expect("dial our own onion service");
        s.write_all(b"ping").await.unwrap();
        s.flush().await.unwrap();
        let mut back = [0u8; 4];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");
    }
}
