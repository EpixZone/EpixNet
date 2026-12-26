//! Assembled EDX link establishment: the glue that turns a freshly
//! connected transport stream into a live multiplexed [`Conn`].
//!
//! The pieces existed separately (the [`frame`] magic, the [`noise`]
//! handshake, [`Conn::start`]) but nothing joined them, so every caller
//! had to reproduce the exact order. This module is that order, once:
//!
//! - dialer: `write magic -> read magic -> Noise-XXhfs initiator -> Conn`
//! - returning onion dialer: send magic and public opener together, check reply magic, finish Noise
//! - acceptor: `read magic -> write magic -> Noise-XXhfs responder -> Conn`
//!
//! The magic travels in the clear, so a clearnet accept loop can drop a
//! connection that is not an EDX peer on its first byte before spending a
//! Noise handshake on it (see `epix_protocol::PeerServer`).

use std::io;

use epix_transport::PeerStream;
use tokio::sync::mpsc;

use crate::conn::{Conn, Incoming};
use crate::frame;
use crate::noise;
use crate::server::{HelloHint, PeerIdentity, ServeCtx};

/// A live EDX link: the multiplexed connection, its inbound-request
/// receiver (drop it for a pure client), and the Noise handshake hash the
/// Hello channel binding signs (see [`crate::server::client_hello`]).
pub struct Link {
    pub conn: Conn,
    pub incoming: mpsc::Receiver<Incoming>,
    pub handshake_hash: [u8; 32],
}

/// Establish an EDX link as the DIALER over an already-connected
/// stream. Sends the magic first so the peer can route us, exchanges the
/// Noise-XXhfs handshake, and starts the multiplexed connection.
pub async fn dial(stream: PeerStream) -> io::Result<Link> {
    let mut stream = stream;
    frame::write_magic(&mut stream).await?;
    frame::read_magic(&mut stream).await?;
    Ok(start_dialer(noise::secure_initiator(stream).await?))
}

fn start_dialer(sec: noise::Secured) -> Link {
    let (mut conn, incoming) = Conn::start(sec.stream, true);
    conn.binding = Some(sec.handshake_hash);
    conn.pumps = Some(sec.pumps);
    Link { conn, incoming, handshake_hash: sec.handshake_hash }
}

/// Establish an EDX link as the ACCEPTOR. The 4-byte magic has NOT been
/// consumed yet (this reads and checks it), so an accepted stream goes in
/// untouched. Answers with our own magic, runs the Noise-XXhfs responder, and
/// starts the connection.
pub async fn accept(stream: PeerStream) -> io::Result<Link> {
    let mut stream = stream;
    frame::read_magic(&mut stream).await?;
    frame::write_magic(&mut stream).await?;
    let sec = noise::secure_responder(stream).await?;
    let (mut conn, incoming) = Conn::start(sec.stream, false);
    conn.binding = Some(sec.handshake_hash);
    conn.pumps = Some(sec.pumps);
    Ok(Link { conn, incoming, handshake_hash: sec.handshake_hash })
}

/// Overlays run the same hybrid handshake. The connection retains its
/// transcript for Hello verification, independent of routing policy.
pub async fn accept_overlay(stream: PeerStream) -> io::Result<(Conn, mpsc::Receiver<Incoming>)> {
    let link = accept(stream).await?;
    Ok((link.conn, link.incoming))
}

/// Dialer counterpart to [`accept_overlay`].
pub async fn dial_overlay(stream: PeerStream) -> io::Result<(Conn, mpsc::Receiver<Incoming>)> {
    let link = dial(stream).await?;
    Ok((link.conn, link.incoming))
}

/// Reconnect to a recently authenticated EDX2 onion endpoint. Only the
/// empty-payload opening message accompanies the marker. The caller must
/// still verify a fresh Hello before registering or using this connection.
pub async fn redial_onion(stream: PeerStream) -> io::Result<(Conn, mpsc::Receiver<Incoming>)> {
    let link = start_dialer(noise::secure_initiator_with_magic(stream).await?);
    Ok((link.conn, link.incoming))
}

/// Reconnect and authenticate in one call so a buffered Tor stream can
/// flush the finish with Hello. Earlier signed capabilities select only
/// the proof encoding. No caller gets the link until HelloAck verifies.
pub async fn redial_onion_authenticated(
    stream: PeerStream,
    ctx: &crate::server::ServeCtx,
    listen: Vec<epix_core::PeerAddr>,
    previous_caps: u32,
) -> io::Result<(Conn, mpsc::Receiver<Incoming>, crate::server::PeerIdentity)> {
    let previous = HelloHint::from_caps(previous_caps);
    let (conn, incoming, identity, _) =
        dial_authenticated(stream, ctx, listen, DialMode::ReturningOnion(&previous)).await?;
    Ok((conn, incoming, identity))
}

/// Only a returning onion service gets the combined marker and opener.
/// Other routes always wait for the marker echo before starting Noise.
pub enum DialMode<'a> {
    First,
    Returning(&'a HelloHint),
    ReturningOnion(&'a HelloHint),
}

/// Establish a new session, returning a proof encoding hint for this
/// endpoint only after verifying its response against the new transcript.
pub async fn dial_authenticated(
    stream: PeerStream,
    ctx: &ServeCtx,
    listen: Vec<epix_core::PeerAddr>,
    mode: DialMode<'_>,
) -> io::Result<(Conn, mpsc::Receiver<Incoming>, PeerIdentity, HelloHint)> {
    let (link, previous) = match mode {
        DialMode::First => (dial(stream).await?, None),
        DialMode::Returning(hint) => (dial(stream).await?, Some(hint)),
        DialMode::ReturningOnion(hint) => {
            (start_dialer(noise::redial_with_hello(stream).await?), Some(hint))
        }
    };
    // A winning ping on the old link can cancel this future mid-flush.
    // Abort both pumps on cancellation as well as on an invalid reply.
    struct Pending<'a>(Option<&'a Conn>);
    impl Drop for Pending<'_> {
        fn drop(&mut self) {
            if let Some(conn) = self.0 {
                conn.shutdown();
            }
        }
    }
    let mut pending = Pending(Some(&link.conn));
    let (identity, hint) =
        crate::server::client_hello_inner(&link.conn, ctx, listen, None, previous).await?;
    pending.0 = None;
    drop(pending);
    Ok((link.conn, link.incoming, identity, hint))
}
