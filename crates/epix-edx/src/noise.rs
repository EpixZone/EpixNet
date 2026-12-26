//! EDX2 uses hybrid Noise XXhfs on every link, including overlays.
//! EDX1 is rejected before the handshake. X25519 and ML-KEM-1024
//! contribute to the same session through snow's HFS pattern.
//!
//! The Noise static key is per-connection. The role-specific Hello proof
//! binds the node's two signing keys to the resulting session.
//!
//! Transport records: `u16-LE length ‖ noise ciphertext`, stateless
//! transport mode with per-direction implicit nonces (order = nonce), so
//! the two pump tasks share one `Arc<StatelessTransportState>`.

use std::io;
use std::sync::Arc;

use epix_transport::PeerStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The one cipher suite EDX speaks. Fixed - negotiation is a downgrade
/// surface, and every node ships the same build.
pub const PATTERN: &str = "Noise_XXhfs_25519+MLKEM1024_ChaChaPoly_BLAKE2s";
const XX_REPLY: usize = crate::noise_kem::NN_REPLY + 48; // encrypted static
const XX_FINISH: usize = 48 + 16; // encrypted static and empty payload tag

/// Max plaintext per noise record (65535 - 16 tag, rounded down).
const RECORD_PLAINTEXT: usize = 60_000;

/// How long the inbound pump waits for the next record before giving the
/// socket up. Deliberately well past the server's 300s idle reaper: a link the
/// reaper already dropped must not be kept alive by this, and a link still in
/// use must not be cut by it. This is the backstop for a transport that goes
/// quiet without ever sending FIN, where the `gone` signal alone cannot help
/// because the pump has no other wakeup source.
const IDLE_RECORD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// Which side of the handshake made a binding signature. The signed
/// payload commits to it, so an initiator's signature never verifies as a
/// responder's. Without that separation both sides sign the same string,
/// and a responder can echo the dialer's own `node_pk` plus its `Hello`
/// signature back in the `HelloAck` and be accepted as that identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The dialing side, which signs its `Hello`.
    Initiator,
    /// The accepting side, which signs its `HelloAck`.
    Responder,
}

impl Role {
    fn tag(self) -> &'static str {
        match self {
            Role::Initiator => "initiator",
            Role::Responder => "responder",
        }
    }
}

/// Domain-separated payload the node key signs to bind its identity AND
/// its role to this session. Version 3 requires a hybrid proof.
fn binding_payload(handshake_hash: &[u8; 32], role: Role, caps: u32, version: &str) -> String {
    use crate::msg::NET_ID;
    let mut hex = String::with_capacity(64);
    for b in handshake_hash {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    format!("epix-edx-binding-v3:{}:{hex}\n{NET_ID}\n{caps}\n{version}", role.tag())
}

/// Bind the session, role, network, capabilities and version with both
/// node keys. The dialer signs its Hello as [`Role::Initiator`] and the
/// acceptor signs its HelloAck as [`Role::Responder`].
pub fn sign_binding(
    handshake_hash: &[u8; 32],
    privatekey: &str,
    seed: &[u8; 32],
    role: Role,
    caps: u32,
    version: &str,
) -> io::Result<Vec<u8>> {
    let challenge = binding_payload(handshake_hash, role, caps, version);
    crate::proof::sign(&challenge, privatekey, seed).map_err(io::Error::other)
}

/// Verify a Hello or HelloAck against its claimed node address and the
/// expected role, returning the authenticated ML-DSA key for peer identity.
pub fn verify_binding<'a>(
    handshake_hash: &[u8; 32],
    address: &str,
    sig: &'a [u8],
    role: Role,
    caps: u32,
    version: &str,
) -> Option<&'a str> {
    let challenge = binding_payload(handshake_hash, role, caps, version);
    crate::proof::verify(&challenge, address, sig, None)
}

/// A secured stream plus the session facts the handshake produced.
pub struct Secured {
    pub stream: PeerStream,
    pub(crate) pumps: [tokio::task::AbortHandle; 2],
    /// Uniquely fingerprints this session; what the binding signs.
    pub handshake_hash: [u8; 32],
    /// The peer's Noise static public key (NOT its identity - identity
    /// is the bound node key).
    pub remote_static: [u8; 32],
}

enum Start {
    Initiator,
    InitiatorWithMagic,
    RedialWithHello,
    Responder,
}

/// Run Noise-XX as the dialing side and wrap the stream.
pub async fn secure_initiator(inner: PeerStream) -> io::Result<Secured> {
    secure(inner, Start::Initiator).await
}

/// Only for an EDX reconnect. The public opener can travel with our marker.
/// The peer marker still has to match before we process a handshake reply.
pub(crate) async fn secure_initiator_with_magic(inner: PeerStream) -> io::Result<Secured> {
    secure(inner, Start::InitiatorWithMagic).await
}

/// Caller immediately sends Hello. Its record flush also flushes the finish.
pub(crate) async fn redial_with_hello(inner: PeerStream) -> io::Result<Secured> {
    secure(inner, Start::RedialWithHello).await
}

/// Run Noise-XX as the accepting side and wrap the stream.
pub async fn secure_responder(inner: PeerStream) -> io::Result<Secured> {
    secure(inner, Start::Responder).await
}

fn noise_err(e: snow::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("noise: {e}"))
}

async fn read_record(inner: &mut PeerStream, buf: &mut [u8]) -> io::Result<()> {
    let mut len = [0u8; 2];
    inner.read_exact(&mut len).await?;
    if usize::from(u16::from_le_bytes(len)) != buf.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "wrong XXhfs record length"));
    }
    inner.read_exact(buf).await?;
    Ok(())
}

async fn queue_record(inner: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    debug_assert!(bytes.len() <= u16::MAX as usize);
    inner.write_all(&(bytes.len() as u16).to_le_bytes()).await?;
    inner.write_all(bytes).await
}

async fn write_record(inner: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    queue_record(inner, bytes).await?;
    inner.flush().await
}

/// A handshake builder for [`PATTERN`] on this crate's primitives.
fn builder<'a>() -> snow::Builder<'a> {
    crate::noise_kem::builder("XXhfs", PATTERN)
}

// One flush for Arti. Read the four-byte echo concurrently so an unchanged
// acceptor can flush it even when the stream buffers are smaller than a record.
async fn exchange_opening(inner: &mut PeerStream, opening: &[u8]) -> io::Result<()> {
    if opening.len() != crate::noise_kem::FIRST {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected XXhfs opener"));
    }
    let (mut rx, tx) = tokio::io::split(inner);
    let send = async {
        let mut tx = tokio::io::BufWriter::with_capacity(crate::MAGIC.len() + 2 + opening.len(), tx);
        tx.write_all(&crate::MAGIC).await?;
        write_record(&mut tx, opening).await
    };
    tokio::try_join!(send, crate::frame::read_magic(&mut rx))?;
    Ok(())
}

async fn secure(mut inner: PeerStream, start: Start) -> io::Result<Secured> {
    let initiator = !matches!(start, Start::Responder);
    let keypair = builder().generate_keypair().map_err(noise_err)?;
    let builder = builder().local_private_key(&keypair.private).map_err(noise_err)?;
    let mut hs = if initiator {
        builder.build_initiator().map_err(noise_err)?
    } else {
        builder.build_responder().map_err(noise_err)?
    };

    let mut out = vec![0u8; XX_REPLY];
    let mut record = vec![0u8; XX_REPLY];
    if initiator {
        // -> e, e1
        let n = hs.write_message(&[], &mut out).map_err(noise_err)?;
        if matches!(start, Start::InitiatorWithMagic | Start::RedialWithHello) {
            exchange_opening(&mut inner, &out[..n]).await?;
        } else {
            write_record(&mut inner, &out[..n]).await?;
        }
        // <- e, ee, ekem1, s, es
        read_record(&mut inner, &mut record).await?;
        hs.read_message(&record, &mut []).map_err(noise_err)?;
        // -> s, se
        let n = hs.write_message(&[], &mut out).map_err(noise_err)?;
        queue_record(&mut inner, &out[..n]).await?;
        // Standalone callers may wait for the acceptor before sending a
        // request. Only the combined redial can rely on the next flush.
        if !matches!(start, Start::RedialWithHello) {
            inner.flush().await?;
        }
    } else {
        read_record(&mut inner, &mut record[..crate::noise_kem::FIRST]).await?;
        hs.read_message(&record[..crate::noise_kem::FIRST], &mut []).map_err(noise_err)?;
        let n = hs.write_message(&[], &mut out).map_err(noise_err)?;
        write_record(&mut inner, &out[..n]).await?;
        read_record(&mut inner, &mut record[..XX_FINISH]).await?;
        hs.read_message(&record[..XX_FINISH], &mut []).map_err(noise_err)?;
    }

    let handshake_hash: [u8; 32] = hs
        .get_handshake_hash()
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad handshake hash len"))?;
    let remote_static: [u8; 32] = hs
        .get_remote_static()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no remote static"))?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad remote static len"))?;
    let transport = Arc::new(hs.into_stateless_transport_mode().map_err(noise_err)?);

    // Pump tasks: user's plaintext duplex <-> encrypted records on inner.
    let (user, net) = tokio::io::duplex(256 * 1024);
    let (net_read, net_write) = tokio::io::split(net);
    let (inner_read, inner_write) = tokio::io::split(inner);

    // Teardown signal, the same contract `Conn::start` uses for its own
    // reader/writer pair. The two pumps own the halves of the CALLER's stream -
    // which on the node is the registry's counting stream, holding both the
    // socket and the connection's Stats row - so nothing above this tunnel can
    // free them. The outbound pump ends when the user duplex closes (that is
    // all the EDX layer above holds), and dropping `gone_tx` then unblocks the
    // inbound pump. Without this the inbound pump parks in `read_exact` against
    // a peer that stays connected and silent, and the socket plus its registry
    // row leak for the life of the process even after the idle reaper fired.
    let (gone_tx, gone_rx) = tokio::sync::mpsc::channel::<()>(1);
    let writer = spawn_outbound_pump(net_read, inner_write, transport.clone(), gone_tx);
    let reader = spawn_inbound_pump(inner_read, net_write, transport, gone_rx);

    Ok(Secured {
        stream: Box::pin(user),
        pumps: [writer, reader],
        handshake_hash,
        remote_static,
    })
}

/// Outbound pump: plaintext -> records, nonce = record index. Owns the write
/// half of the caller's stream; ends when the user duplex closes, and its
/// `gone_tx` drop is what releases the inbound pump (see [`secure`]).
fn spawn_outbound_pump<R, W>(
    mut net_read: R,
    mut inner_write: W,
    ts: Arc<snow::StatelessTransportState>,
    gone_tx: tokio::sync::mpsc::Sender<()>,
) -> tokio::task::AbortHandle
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut plain = vec![0u8; RECORD_PLAINTEXT];
        let mut cipher = vec![0u8; RECORD_PLAINTEXT + 16];
        let mut nonce: u64 = 0;
        loop {
            let n = match net_read.read(&mut plain).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let Ok(clen) = ts.write_message(nonce, &plain[..n], &mut cipher) else { break };
            nonce += 1;
            let len_prefix = (clen as u16).to_le_bytes();
            // Deadline on the write, not just the read. A peer that stops
            // draining (full send buffer, zero window) parks this pump in
            // write_all, and a parked outbound pump is worse than a parked
            // inbound one: it holds its half of the caller's stream AND never
            // reaches the `gone_tx` drop below, so the inbound pump cannot be
            // released either and both the socket and the Stats row leak for
            // good. Bounded here so a wedged peer costs one deadline, not a fd.
            let sent = tokio::time::timeout(IDLE_RECORD_TIMEOUT, async {
                inner_write.write_all(&len_prefix).await?;
                inner_write.write_all(&cipher[..clen]).await?;
                inner_write.flush().await
            });
            if !matches!(sent.await, Ok(Ok(()))) {
                break;
            }
        }
        // Both of these matter to teardown: the shutdown is the FIN the peer
        // sees, and dropping the sender is what unblocks the inbound pump so it
        // releases the other half of the caller's stream.
        let _ = inner_write.shutdown().await;
        drop(gone_tx);
    }).abort_handle()
}

/// Inbound pump: records -> plaintext, nonce = record index. Any tamper fails
/// the AEAD and tears the stream down. Owns the read half of the caller's
/// stream; unblocked by the outbound pump dropping `gone_rx`'s sender.
fn spawn_inbound_pump<R, W>(
    mut inner_read: R,
    mut net_write: W,
    transport: Arc<snow::StatelessTransportState>,
    mut gone_rx: tokio::sync::mpsc::Receiver<()>,
) -> tokio::task::AbortHandle
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut record = Vec::new();
        let mut plain = vec![0u8; RECORD_PLAINTEXT + 16];
        let mut nonce: u64 = 0;
        loop {
            let mut len = [0u8; 2];
            // Stop on a dead socket, on the tunnel above winding down, or on a
            // transport that has gone quiet without ever sending FIN (a
            // half-dead flow, a stalled circuit). The last case is why there is
            // a deadline and not just the `gone` signal: a peer can hold the
            // socket open with no wakeup source at all.
            let read_len = tokio::time::timeout(IDLE_RECORD_TIMEOUT, inner_read.read_exact(&mut len));
            let stop = tokio::select! {
                biased;
                _ = gone_rx.recv() => true,
                r = read_len => !matches!(r, Ok(Ok(_))),
            };
            if stop {
                break;
            }
            record.resize(u16::from_le_bytes(len) as usize, 0);
            let read_body =
                tokio::time::timeout(IDLE_RECORD_TIMEOUT, inner_read.read_exact(&mut record));
            if !matches!(read_body.await, Ok(Ok(_))) {
                break;
            }
            let Ok(n) = transport.read_message(nonce, &record, &mut plain) else { break };
            nonce += 1;
            // Deadline on the write, for the same reason as the outbound
            // pump's: this half of the duplex cannot be dropped on its own,
            // so a consumer above that stops reading (the duplex fills and
            // nothing drains it) parks this pump in write_all with no wakeup
            // source, and the caller's stream plus its Stats row leak.
            let wrote = tokio::time::timeout(IDLE_RECORD_TIMEOUT, net_write.write_all(&plain[..n]));
            if !matches!(wrote.await, Ok(Ok(()))) {
                break;
            }
        }
        let _ = net_write.shutdown().await;
    }).abort_handle()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (PeerStream, PeerStream) {
        let (a, b) = tokio::io::duplex(1 << 16);
        (Box::pin(a), Box::pin(b))
    }

    async fn secured_pair() -> (Secured, Secured) {
        let (a, b) = pair();
        let (a, b) =
            tokio::join!(secure_initiator(a), secure_responder(b));
        (a.unwrap(), b.unwrap())
    }

    #[tokio::test]
    async fn rejects_legacy_and_oversized_handshake_records_before_reading_the_body() {
        for length in [32u16, u16::MAX] {
            let (mut remote, local) = pair();
            remote.write_all(&length.to_le_bytes()).await.unwrap();
            let error = secure_responder(local).await.err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn handshake_and_bidirectional_data() {
        let (mut a, mut b) = secured_pair().await;
        assert_eq!(a.handshake_hash, b.handshake_hash, "both sides bind the same session");

        a.stream.write_all(b"from a").await.unwrap();
        let mut buf = [0u8; 6];
        b.stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"from a");

        b.stream.write_all(b"from b").await.unwrap();
        a.stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"from b");
    }

    #[tokio::test]
    async fn large_transfer_survives_record_chunking() {
        let (mut a, mut b) = secured_pair().await;
        let data: Vec<u8> = (0..300_000usize).map(|i| (i % 251) as u8).collect();
        let expect = data.clone();
        let writer = tokio::spawn(async move {
            a.stream.write_all(&data).await.unwrap();
            a // keep alive
        });
        let mut got = vec![0u8; expect.len()];
        b.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expect);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn tampered_ciphertext_tears_the_stream_down() {
        // a <-> proxy <-> b, proxy flips one ciphertext byte.
        let (a_end, proxy_a) = pair();
        let (b_end, proxy_b) = pair();
        tokio::spawn(async move {
            let (mut ar, mut aw) = tokio::io::split(proxy_a);
            let (mut br, mut bw) = tokio::io::split(proxy_b);
            let a_to_b = async move {
                let mut buf = [0u8; 4096];
                let mut total = 0usize;
                loop {
                    let n = match ar.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    // Flip a byte deep in the stream (after the
                    // hybrid handshake, ~1.7 KiB in this direction).
                    for byte in buf[..n].iter_mut() {
                        total += 1;
                        if total == 1900 {
                            *byte ^= 0x80;
                        }
                    }
                    if bw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            };
            let b_to_a = async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match br.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if aw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(a_to_b, b_to_a);
        });

        let (a, b) = tokio::join!(secure_initiator(a_end), secure_responder(b_end));
        let (mut a, mut b) = (a.unwrap(), b.unwrap());

        // Push enough data through a->b to cross byte 1900 on the wire.
        let payload = vec![7u8; 2000];
        let _ = a.stream.write_all(&payload).await;
        let mut got = vec![0u8; 2000];
        let res = b.stream.read_exact(&mut got).await;
        assert!(res.is_err(), "tampered record must not deliver plaintext");
    }

    #[tokio::test]
    async fn channel_binding_signs_and_verifies() {
        let (a, b) = secured_pair().await;
        let priv_hex = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";
        let address = epix_crypt::privatekey_to_address(priv_hex).unwrap();

        let sig = sign_binding(&a.handshake_hash, priv_hex, &[7; 32], Role::Initiator, 3, "v1").unwrap();
        // The peer verifies with the SAME hash (it has its own copy).
        assert!(verify_binding(&b.handshake_hash, &address, &sig, Role::Initiator, 3, "v1").is_some());

        assert!(verify_binding(&b.handshake_hash, &address, &sig, Role::Initiator, 2, "v1").is_none());
        assert!(verify_binding(&b.handshake_hash, &address, &sig, Role::Initiator, 3, "v2").is_none());

        // A different session's signature does not transfer (spoofing a
        // node id across sessions fails).
        let (c, _d) = secured_pair().await;
        assert!(verify_binding(&c.handshake_hash, &address, &sig, Role::Initiator, 3, "v1").is_none());

        // A different key's signature fails against this node_pk.
        let other_priv = "2222222222222222222222222222222222222222222222222222222222222222";
        let bad = sign_binding(&a.handshake_hash, other_priv, &[7; 32], Role::Initiator, 3, "v1").unwrap();
        assert!(verify_binding(&b.handshake_hash, &address, &bad, Role::Initiator, 3, "v1").is_none());
    }

    /// A binding signed in one role must not verify in the other. Without
    /// this the responder could echo the dialer's own node_pk and `Hello`
    /// signature back in its `HelloAck` and be accepted as that identity.
    #[tokio::test]
    async fn a_binding_does_not_transfer_between_roles() {
        let (a, b) = secured_pair().await;
        let priv_hex = "11b913374fe145476b2798a4f6b88753c6228d8ea950f905723bcdbb343df0e7";
        let address = epix_crypt::privatekey_to_address(priv_hex).unwrap();

        // What a dialer puts in its Hello: valid as an initiator, and the
        // reflection back as a HelloAck must fail.
        let hello_sig = sign_binding(&a.handshake_hash, priv_hex, &[7; 32], Role::Initiator, 3, "v1").unwrap();
        assert!(verify_binding(&b.handshake_hash, &address, &hello_sig, Role::Initiator, 3, "v1").is_some());
        assert!(
            verify_binding(&b.handshake_hash, &address, &hello_sig, Role::Responder, 3, "v1").is_none(),
            "an initiator's signature must not pass as a responder's"
        );

        // And the mirror: an acceptor's HelloAck signature is not a Hello.
        let ack_sig = sign_binding(&a.handshake_hash, priv_hex, &[7; 32], Role::Responder, 3, "v1").unwrap();
        assert!(verify_binding(&b.handshake_hash, &address, &ack_sig, Role::Responder, 3, "v1").is_some());
        assert!(
            verify_binding(&b.handshake_hash, &address, &ack_sig, Role::Initiator, 3, "v1").is_none(),
            "a responder's signature must not pass as an initiator's"
        );
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// The handshake must produce the bytes of the published Cacophony vector
    /// for this pattern. A change in the X25519, ChaCha20-Poly1305 or BLAKE2s
    /// code in `noise_crypto` would break peers on other builds, and fails
    /// here.
    #[test]
    fn handshake_matches_the_published_noise_vector() {
        let prologue = unhex("4a6f686e2047616c74");
        let init_static = unhex("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1");
        let init_ephemeral =
            unhex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a");
        let resp_static = unhex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893");
        let resp_ephemeral =
            unhex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b");
        // Payload and expected ciphertext, in the order the two sides send them.
        let messages = [
            ("4c756477696720766f6e204d69736573", "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573"),
            ("4d757272617920526f746862617264", "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088437c365eb362a1c991b0557fe8a7fb187d99346765d93ec63db6c1b01504ebeec55a2298d2dbff80eff034d20595153f63a196a6cead1e11b2bb13e336fa13616dd3e8b0a070c882ed3f1a78c7c06c93"),
            ("462e20412e20486179656b", "46c3307de83b014258717d97781c1f50936d8b7d50c0722a1739654d10392d415b670c114f79b9a4f80541570f77ce88802efa4220cff733e7b5668ba38059ec904b4b8eef9448085faf51"),
            ("4361726c204d656e676572", "d5e83adfaac5dc324a68f1862df54549e56d209fba707205f328b2"),
            ("4a65616e2d426170746973746520536179", "d102c9029b1f55c788f561ba7737afbccef9c9f1bf2f238167fd40ba9c1c134867"),
        ];

        fn fixed<'a>(
            secret: &'a [u8],
            ephemeral: &'a [u8],
            prologue: &'a [u8],
        ) -> snow::Builder<'a> {
            // This published vector checks the classical primitives only.
            snow::Builder::with_resolver(
                "Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap(),
                Box::new(crate::noise_crypto::Resolver),
            )
                .local_private_key(secret)
                .unwrap()
                .fixed_ephemeral_key_for_testing_only(ephemeral)
                .prologue(prologue)
                .unwrap()
        }
        let mut initiator =
            fixed(&init_static, &init_ephemeral, &prologue).build_initiator().unwrap();
        let mut responder =
            fixed(&resp_static, &resp_ephemeral, &prologue).build_responder().unwrap();

        let mut wire = [0u8; 256];
        let mut plain = [0u8; 256];
        for (turn, (payload, ciphertext)) in messages[..3].iter().enumerate() {
            let (sender, receiver) = if turn % 2 == 0 {
                (&mut initiator, &mut responder)
            } else {
                (&mut responder, &mut initiator)
            };
            let sent = sender.write_message(&unhex(payload), &mut wire).unwrap();
            assert_eq!(wire[..sent], unhex(ciphertext)[..], "handshake message {turn}");
            let read = receiver.read_message(&wire[..sent], &mut plain).unwrap();
            assert_eq!(plain[..read], unhex(payload)[..]);
        }

        let hash = unhex("6c4c56cf71612f72d05ceb96c0155e6f4ea54a26b504c93de632a2db4a49d200");
        assert_eq!(initiator.get_handshake_hash(), &hash[..]);
        assert_eq!(responder.get_handshake_hash(), &hash[..]);

        let mut initiator = initiator.into_transport_mode().unwrap();
        let mut responder = responder.into_transport_mode().unwrap();
        for (turn, (payload, ciphertext)) in messages[3..].iter().enumerate() {
            let (sender, receiver) = if turn % 2 == 0 {
                (&mut responder, &mut initiator)
            } else {
                (&mut initiator, &mut responder)
            };
            let sent = sender.write_message(&unhex(payload), &mut wire).unwrap();
            assert_eq!(wire[..sent], unhex(ciphertext)[..], "transport message {turn}");
            let read = receiver.read_message(&wire[..sent], &mut plain).unwrap();
            assert_eq!(plain[..read], unhex(payload)[..]);
        }
    }

    /// A changed ciphertext, tag or truncated record must fail to decrypt.
    #[test]
    fn transport_rejects_tampered_records() {
        let initiator_keys = builder().generate_keypair().unwrap();
        let responder_keys = builder().generate_keypair().unwrap();
        let mut initiator = builder()
            .local_private_key(&initiator_keys.private)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut responder = builder()
            .local_private_key(&responder_keys.private)
            .unwrap()
            .build_responder()
            .unwrap();
        let mut wire = [0u8; XX_REPLY];
        let mut plain = [0u8; 256];
        for turn in 0..3 {
            let (sender, receiver) = if turn % 2 == 0 {
                (&mut initiator, &mut responder)
            } else {
                (&mut responder, &mut initiator)
            };
            let sent = sender.write_message(&[], &mut wire).unwrap();
            assert_eq!(sent, [crate::noise_kem::FIRST, XX_REPLY, XX_FINISH][turn]);
            receiver.read_message(&wire[..sent], &mut plain).unwrap();
        }
        let initiator = initiator.into_stateless_transport_mode().unwrap();
        let responder = responder.into_stateless_transport_mode().unwrap();

        let sent = initiator.write_message(7, b"payload", &mut wire).unwrap();
        assert_eq!(responder.read_message(7, &wire[..sent], &mut plain).unwrap(), 7);
        assert_eq!(&plain[..7], b"payload");

        for flipped in [0, sent - 1] {
            let mut bad = wire;
            bad[flipped] ^= 1;
            assert!(responder.read_message(7, &bad[..sent], &mut plain).is_err());
        }
        assert!(responder.read_message(8, &wire[..sent], &mut plain).is_err(), "wrong nonce");
        assert!(responder.read_message(7, &wire[..sent - 1], &mut plain).is_err(), "short tag");
        assert!(responder.read_message(7, &wire[..3], &mut plain).is_err(), "shorter than a tag");
    }
}
