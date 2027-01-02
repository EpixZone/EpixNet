//! `epix-transport` - the byte-stream abstraction beneath the wire protocol.
//!
//! `epix-protocol`'s connection runs over a [`PeerStream`], so the same
//! EDX logic works over TCP, Tor, I2P and the Reticulum mesh - each is just
//! another [`Transport`] that yields a `PeerStream` (TCP lives here; the others
//! live in `epix-tor`, `epix-i2p` and `epix-reticulum`).

use async_trait::async_trait;
use epix_core::{Error, PeerAddr, Result};
use std::net::IpAddr;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Anything that is an async, bidirectional, owned byte stream.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

/// An established, transport-agnostic stream to a peer.
///
/// `Pin<Box<dyn …>>` so it implements `AsyncRead`/`AsyncWrite` directly (via
/// tokio's `Pin<P>` blankets) and `AsyncReadExt`/`AsyncWriteExt` just work.
pub type PeerStream = Pin<Box<dyn AsyncReadWrite>>;

/// A way to reach peers. One impl per physical/overlay transport.
#[async_trait]
pub trait Transport: Send + Sync {
    fn scheme(&self) -> &'static str;
    async fn dial(&self, addr: &PeerAddr) -> Result<PeerStream>;

    /// Look up a DNS name on this transport so callers can check the addresses
    /// before dialing. An overlay must never fall back to the system resolver.
    async fn resolve_host(&self, _host: &str) -> Result<Vec<IpAddr>> {
        Err(Error::Protocol("DNS unavailable on this transport".into()))
    }

    /// Dial `addr` on transfer `lane`.
    ///
    /// Lane 0 is the ordinary link every transport already gives, shared by
    /// the control RPCs. Higher lanes ask for an INDEPENDENT path to the same
    /// peer where the transport has one to give: over Tor that is a separate
    /// circuit, which matters because a circuit's throughput is bounded by its
    /// flow-control window divided by the round trip - about 250 KB/s on a
    /// six-hop onion path - no matter how fast either end's link is. Striping
    /// a bulk fetch across several lanes is the only way past that ceiling.
    ///
    /// A transport with one physical path (TCP) ignores the lane; its default
    /// here dials normally, so extra lanes cost nothing and change nothing.
    async fn dial_lane(&self, addr: &PeerAddr, _lane: u8) -> Result<PeerStream> {
        self.dial(addr).await
    }
}

/// Read the first byte of a stream to route on it, and return it alongside
/// a stream that still yields that byte. Portable across every transport
/// (no `TcpStream::peek`, which overlays lack): the byte is buffered and
/// replayed, so the EDX handshake sees the untouched stream. Used by the
/// accept loop to drop a connection that does not open with the EDX magic.
pub async fn peek_first_byte(mut stream: PeerStream) -> Result<(u8, PeerStream)> {
    use tokio::io::AsyncReadExt;
    let mut first = [0u8; 1];
    stream
        .read_exact(&mut first)
        .await
        .map_err(|e| Error::Protocol(format!("peek: {e}")))?;
    let rewound: PeerStream = Box::pin(Prefixed { prefix: first, pos: 0, inner: stream });
    Ok((first[0], rewound))
}

/// A stream with a leading byte to replay before delegating to the inner
/// stream (see [`peek_first_byte`]).
struct Prefixed {
    prefix: [u8; 1],
    pos: usize,
    inner: PeerStream,
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Clearnet TCP.
#[derive(Debug, Default, Clone, Copy)]
pub struct TcpTransport;

#[async_trait]
impl Transport for TcpTransport {
    fn scheme(&self) -> &'static str {
        "tcp"
    }

    async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>> {
        // A fully qualified name avoids expanding a target with local search suffixes.
        let name = format!("{}.", host.trim_end_matches('.'));
        let addresses = tokio::net::lookup_host((name.as_str(), 0))
            .await
            .map_err(|e| Error::Protocol(format!("DNS lookup failed: {e}")))?;
        Ok(addresses.map(|address| address.ip()).collect())
    }

    async fn dial(&self, addr: &PeerAddr) -> Result<PeerStream> {
        match addr {
            PeerAddr::Ip(sa) => {
                let stream = TcpStream::connect(sa)
                    .await
                    .map_err(|e| Error::Protocol(format!("tcp connect {sa}: {e}")))?;
                let _ = stream.set_nodelay(true);
                Ok(Box::pin(stream))
            }
            other => Err(Error::Protocol(format!(
                "TcpTransport cannot dial a `{}` peer",
                other.scheme()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tcp_transport_dials_and_streams_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Echo server.
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            sock.read_exact(&mut buf).await.unwrap();
            sock.write_all(&buf).await.unwrap();
        });

        let mut stream = TcpTransport.dial(&PeerAddr::Ip(addr)).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 5];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hello");
    }

    #[tokio::test]
    async fn tcp_transport_rejects_non_ip() {
        let result = TcpTransport.dial(&PeerAddr::Rns([0; 16])).await;
        assert!(result.is_err());
        let err = result.err().unwrap();
        assert!(format!("{err}").contains("cannot dial"));
    }
}
