use super::{Capability, Duration, Engine, Network, Reply, Response, Session, STANDARD};
use evx_api::network::{endpoint, SocketAction, DATAGRAM, PAYLOAD};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub(super) enum Connection {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

impl Connection {
    fn capability(&self) -> Capability {
        match self {
            Self::Tcp(_) => Capability::NetworkTcp,
            Self::Udp(_) => Capability::NetworkUdp,
        }
    }

    async fn send(&mut self, net: &Network, data: Vec<u8>) -> Reply {
        net.pace()?;
        net.charge(data.len())?;
        let bytes = match self {
            Self::Tcp(stream) => {
                stream
                    .write_all(&data)
                    .await
                    .map_err(|_| "TCP write failed")?;
                data.len()
            }
            Self::Udp(socket) => socket.send(&data).await.map_err(|_| "UDP send failed")?,
        };
        Ok(Response::Write { ok: true, bytes })
    }

    async fn receive(&mut self, net: &Network) -> Reply {
        let mut buf = [0; PAYLOAD];
        let bytes = match self {
            Self::Tcp(stream) => stream.read(&mut buf).await,
            Self::Udp(socket) => socket.recv(&mut buf[..=DATAGRAM]).await,
        }
        .map_err(|_| "receive failed")?;
        net.charge(bytes)?;
        let tcp = matches!(self, Self::Tcp(_));
        if !tcp && bytes > DATAGRAM {
            return Err("datagram too large".into());
        }
        Ok(Response::Received {
            ok: true,
            bytes,
            eof: tcp && bytes == 0,
            data_b64: STANDARD.encode(&buf[..bytes]),
        })
    }
}
impl Session {
    async fn open_socket(&self, cap: Capability, host: &str, port: u16) -> Reply {
        let net = &self.network;
        net.require(cap, &endpoint(host, port))?;
        net.check_capacity()?;
        net.pace()?;
        let handle = net.reserve()?;
        let addr = SocketAddr::new(self.resolve_public(cap, host).await?, port);
        let connection = match cap {
            Capability::NetworkTcp => Connection::Tcp(
                TcpStream::connect(addr)
                    .await
                    .map_err(|_| "TCP connection failed")?,
            ),
            Capability::NetworkUdp => {
                let local = if addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = UdpSocket::bind(local)
                    .await
                    .map_err(|_| "UDP unavailable")?;
                socket
                    .connect(addr)
                    .await
                    .map_err(|_| "UDP connection failed")?;
                Connection::Udp(socket)
            }
            _ => return Err("invalid transport".into()),
        };
        self.direct(cap).await?;
        net.sockets.lock().unwrap().insert(handle, connection);
        Ok(Response::Open { ok: true, handle })
    }

    pub(super) async fn socket_call(&self, cap: Capability, action: SocketAction) -> Reply {
        let handle = match &action {
            SocketAction::Open { host, port } => {
                return self
                    .open_socket(cap, &host.to_ascii_lowercase(), *port)
                    .await
            }
            SocketAction::Send { handle, .. }
            | SocketAction::Receive { handle, .. }
            | SocketAction::Close { handle } => *handle,
        };
        let net = &self.network;
        // One in-flight host call per session. Cancellation drops the socket
        // instead of retaining an indeterminate write for a later retry.
        let mut connection = {
            let mut sockets = net.sockets.lock().unwrap();
            if sockets.get(&handle).map(Connection::capability) != Some(cap) {
                return Err("unknown socket".into());
            }
            sockets.remove(&handle).unwrap()
        };
        self.direct(cap).await?;
        let result = match action {
            SocketAction::Send { data_b64, .. } => Ok(connection.send(net, data_b64).await?),
            SocketAction::Receive { wait_ms, .. } => {
                match tokio::time::timeout(
                    Duration::from_millis(wait_ms.into()),
                    connection.receive(net),
                )
                .await
                {
                    Ok(result) => Ok(result?),
                    Err(_) => Err("no data".into()),
                }
            }
            SocketAction::Close { .. } => return Ok(Response::Write { ok: true, bytes: 0 }),
            SocketAction::Open { .. } => unreachable!(),
        };
        net.sockets.lock().unwrap().insert(handle, connection);
        result
    }
}
