//! iOS can discard a listening socket during suspension without completing
//! its pending accept. All three ports are already known to the web views.
//! On wake, try to bind the *same* address while retaining the existing socket.
//! A live listener keeps its port, so a normal foreground event changes nothing.

use axum::serve::Listener;
use std::{io, net::SocketAddr, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub struct IosListener {
    socket: TcpListener,
    addr: SocketAddr,
    wake: watch::Receiver<()>,
}

impl IosListener {
    pub fn new(socket: TcpListener, wake: watch::Receiver<()>) -> io::Result<Self> {
        let addr = socket.local_addr()?;
        Ok(Self { socket, addr, wake })
    }

    async fn restore(&mut self) -> io::Result<()> {
        if !self.addr.ip().is_loopback() {
            return Ok(());
        }
        match TcpListener::bind(self.addr).await {
            Ok(socket) => {
                self.socket = socket;
                eprintln!("Restored local listener {}", self.addr);
            }
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Same interface as TcpListener::accept for the SOCKS accept loop.
    pub async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        Ok(self.accept_connection().await)
    }

    async fn accept_connection(&mut self) -> (TcpStream, SocketAddr) {
        loop {
            tokio::select! {
                changed = self.wake.changed(), if self.wake.has_changed().is_ok() => {
                    if changed.is_err() { continue; }
                }
                result = self.socket.accept() => match result {
                    Ok(connection) => return connection,
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                }
            }
            // A network transition can briefly leave loopback unavailable.
            while let Err(error) = self.restore().await {
                eprintln!("Retrying local listener {}: {error}", self.addr);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

impl Listener for IosListener {
    type Io = TcpStream;
    type Addr = SocketAddr;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    async fn accept(&mut self) -> (TcpStream, SocketAddr) {
        self.accept_connection().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;
    use tokio::time::timeout;

    async fn bind(wake: watch::Receiver<()>) -> IosListener {
        let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        IosListener::new(socket, wake).unwrap()
    }

    #[tokio::test]
    async fn foreground_preserves_a_live_listener_and_queued_client() {
        let (signal, wake) = watch::channel(());
        let mut listener = bind(wake).await;
        let client = TcpStream::connect(listener.addr).await.unwrap();
        signal.send_replace(());
        listener.restore().await.unwrap();
        let (stream, peer) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        assert_eq!(stream.local_addr().unwrap(), listener.addr);
    }

    #[tokio::test]
    async fn single_network_change_wakes_all_pending_listeners_on_their_original_ports() {
        let state = AppState::new("test");
        let mut services = Vec::new();
        for _ in 0..3 {
            let mut listener = bind(state.listener_wake()).await;
            // Model a discarded socket with a pending accept that never fires.
            // The original address has become free, as after iOS suspension.
            listener.socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let addr = listener.addr;
            let task = tokio::spawn(async move { Listener::accept(&mut listener).await.0 });
            services.push((addr, task));
        }
        tokio::task::yield_now().await;
        state.network_changed().await;
        for (addr, task) in services {
            let client = timeout(Duration::from_secs(3), async {
                loop {
                    if let Ok(client) = TcpStream::connect(addr).await {
                        break client;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let stream = timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stream.local_addr().unwrap(), addr);
            assert_eq!(stream.peer_addr().unwrap(), client.local_addr().unwrap());
        }
    }
}
