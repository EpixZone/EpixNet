use super::{supervise, wait_for_loss};
use crate::{I2pMode, I2pPhase, I2pStatus, I2pTransport, SharedStatus};
use epix_core::Error;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch, RwLock};
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(3);

fn embedded_status() -> SharedStatus {
    Arc::new(RwLock::new(I2pStatus::new(I2pMode::Embedded)))
}

#[tokio::test]
async fn healthy_wake_leaves_sam_alone_until_its_listener_is_lost() {
    let status = embedded_status();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    status.write().await.sam_port = listener.local_addr().unwrap().port();
    let (wake, mut events) = watch::channel(());
    wake.send_replace(());
    let check = wait_for_loss(&status, &mut events);
    tokio::pin!(check);
    assert!(timeout(Duration::from_millis(50), &mut check)
        .await
        .is_err());
    drop(listener);
    wake.send_replace(());
    timeout(DEADLINE, check).await.unwrap();
}

#[tokio::test]
async fn wake_before_port_publication_still_detects_a_discarded_listener() {
    let status = embedded_status();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (wake, mut events) = watch::channel(());
    wake.send_replace(());
    let check = wait_for_loss(&status, &mut events);
    tokio::pin!(check);
    assert!(timeout(Duration::from_millis(50), &mut check)
        .await
        .is_err());
    drop(listener);
    status.write().await.sam_port = port;
    timeout(DEADLINE, check).await.unwrap();
}

#[tokio::test]
async fn sam_restart_drops_detached_tasks_before_starting_a_new_router() {
    let status = embedded_status();
    let transport = I2pTransport::new(status.clone());
    let (wake, events) = watch::channel(());
    let (stop, stopped) = oneshot::channel();
    let (reports, mut started) = mpsc::unbounded_channel();
    let (finished, done) = oneshot::channel();
    let worker = std::thread::spawn(move || {
        supervise(transport, events, stopped, || async {
            let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut current = status.write().await;
            assert_eq!(current.phase, I2pPhase::Starting);
            current.sam_port = socket.local_addr().unwrap().port();
            current.phase = I2pPhase::Ready;
            // Only this detached task holds the guard. It must be gone before
            // another router can take ownership of the same on-disk identity.
            let guard = Arc::new(());
            let task = Arc::downgrade(&guard);
            tokio::spawn(async move {
                std::future::pending::<()>().await;
                drop(guard);
            });
            reports.send((socket, task)).unwrap();
            Ok(())
        });
        finished.send(()).unwrap();
    });
    let (first, old) = timeout(DEADLINE, started.recv()).await.unwrap().unwrap();
    assert!(old.upgrade().is_some());
    drop(first);
    wake.send_replace(());
    let (_second, new) = timeout(DEADLINE, started.recv()).await.unwrap().unwrap();
    assert!(old.upgrade().is_none());
    assert!(new.upgrade().is_some());
    drop(stop);
    timeout(DEADLINE, done).await.unwrap().unwrap();
    worker.join().unwrap();
    assert!(new.upgrade().is_none());
}

#[test]
fn interrupted_bringup_restarts_only_after_confirming_sam_loss() {
    let status = embedded_status();
    let transport = I2pTransport::new(status.clone());
    let (_wake, events) = watch::channel(());
    let (_stop, stopped) = oneshot::channel();
    let starts = AtomicUsize::new(0);
    supervise(transport, events, stopped, || async {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        status.write().await.sam_port = socket.local_addr().unwrap().port();
        match starts.fetch_add(1, Ordering::SeqCst) {
            0 => {
                // Handshake fails before the foreground notification arrives.
                drop(socket);
                Err(Error::Io(std::io::ErrorKind::NotConnected.into()))
            }
            1 => {
                // A protocol error with a working listener must stay visible.
                tokio::spawn(async move {
                    let _ = socket.accept().await;
                });
                Err(Error::Protocol("invalid destination".into()))
            }
            _ => panic!("healthy SAM must not trigger another restart"),
        }
    });
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    assert_eq!(
        status.blocking_read().phase,
        I2pPhase::Failed("protocol: invalid destination".into())
    );
}
