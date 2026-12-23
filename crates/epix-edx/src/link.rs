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
