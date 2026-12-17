//! iOS can discard the embedded router's loopback SAM listener in suspension.
//! Emissary spawns its own SAM server and other detached tasks. Giving the
//! router a private runtime lets us stop them all before reusing its keys.

use super::{bringup, I2p, I2pConfig, I2pMode, I2pPhase, I2pStatus, I2pTransport, SharedStatus};
use epix_core::Result;
use epix_transport::PeerStream;
use std::future::Future;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch, RwLock};

#[cfg(test)]
mod tests;

impl I2p {
    /// Supervise the embedded iOS router for the lifetime of this handle.
    /// An external SAM bridge is owned by its operator and cannot be restarted.
    pub fn spawn_with_wake(
        config: I2pConfig,
        wake: watch::Receiver<()>,
    ) -> (Self, mpsc::Receiver<PeerStream>) {
        if config.mode != I2pMode::Embedded {
            return Self::spawn(config);
        }
        let (tx, rx) = mpsc::channel(16);
        let status = Arc::new(RwLock::new(I2pStatus::new(I2pMode::Embedded)));
        let transport = I2pTransport::new(status.clone());
        let (stop, stopped) = oneshot::channel();
        let worker = transport.clone();
        let shared = status.clone();
        let thread = std::thread::Builder::new()
            .name("epix-i2p".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                supervise(worker, wake, stopped, || {
                    bringup(config.clone(), shared.clone(), tx.clone())
                })
            });
        if let Err(error) = thread {
            status.try_write().expect("worker did not start").phase =
                I2pPhase::Failed(format!("I2P thread: {error}"));
        }
        let handle = Self {
            status,
            transport,
            _router_stop: Some(stop),
        };
        (handle, rx)
    }
}

// A successful bind to the original address proves the old listener is gone.
// In particular, don't interrupt live sessions on ordinary foreground events.
async fn sam_lost(status: &SharedStatus) -> bool {
    let port = status.read().await.sam_port;
    port != 0
        && tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
}

async fn wait_for_loss(status: &SharedStatus, wake: &mut watch::Receiver<()>) {
    while wake.changed().await.is_ok() {
        // A wake can race the initial bind and publication of its port.
        while status.read().await.sam_port == 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if sam_lost(status).await {
            return;
        }
    }
    // Handle lifetime, rather than lifetime of the notification source, owns
    // the router.
    std::future::pending().await
}

fn supervise<F: Future<Output = Result<()>>>(
    transport: I2pTransport,
    mut wake: watch::Receiver<()>,
    mut stopped: oneshot::Receiver<()>,
    mut start: impl FnMut() -> F,
) {
    let status = &transport.status;
    loop {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                status.blocking_write().phase = I2pPhase::Failed(format!("I2P runtime: {error}"));
                return;
            }
        };
        let restart = runtime.block_on(async {
            tokio::select! {
                _ = &mut stopped => false,
                _ = wait_for_loss(status, &mut wake) => true,
                error = async {
                    match start().await {
                        // Inbound accepts and stats now run as detached tasks.
                        Ok(()) => std::future::pending().await,
                        Err(error) => error,
                    }
                } => {
                    // The handshake may see the loss before the wake arrives.
                    if sam_lost(status).await {
                        true
                    } else {
                        status.write().await.phase = I2pPhase::Failed(error.to_string());
                        false
                    }
                }
            }
        });
        if !restart {
            return;
        }
        eprintln!("Restoring embedded I2P after losing the local SAM listener");
        drop(runtime);
        *status.blocking_write() = I2pStatus::new(I2pMode::Embedded);
        for slot in transport.outbound.iter() {
            if let Ok(mut session) = slot.try_lock() {
                *session = None;
            }
        }
    }
}
