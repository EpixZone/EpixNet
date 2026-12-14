//! Local EVX smoke-test peer. Accept real EDX connections on loopback,
//! answer PEX with no further peers and record Update payloads for inspection.
//! This fixture does not verify, apply or forward received content.

use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use epix_blob::{store::Store, ObjId};
use epix_core::PeerAddr;
use epix_edx::{
    link,
    server::{self, ControlProvider, PeerIdentity, ServeCtx, SignedProvider, UpdateSource},
};
use tokio::net::TcpListener;

struct Receiver {
    output: PathBuf,
    count: AtomicUsize,
}

#[async_trait::async_trait]
impl SignedProvider for Receiver {
    async fn get_signed(&self, _: &str, _: &str) -> Option<Vec<u8>> {
        None
    }

    async fn list_signed(&self, _: &str, _: u64) -> Vec<(String, u64, u64)> {
        Vec::new()
    }

    async fn xite_summary(&self, _: &str) -> Option<(u64, u64, u64)> {
        None
    }

    async fn apply_update(
        &self,
        xite: &str,
        path: &str,
        signed: &[u8],
        _: &[(ObjId, Vec<u8>)],
        _: f64,
        _: &[(String, Vec<u8>)],
        _: &[String],
        _: UpdateSource,
    ) -> Result<bool, String> {
        let index = self.count.fetch_add(1, Ordering::Relaxed);
        if index >= 32 || signed.len() > 1024 * 1024 {
            return Err("fixture capture limit exceeded".into());
        }
        // Only the sequence number participates in a path on the host.
        let capture = self.output.join(format!("update-{index}.json"));
        std::fs::write(&capture, signed).map_err(|err| err.to_string())?;
        println!("Update {xite:?} {path:?} captured in {}", capture.display());
        Ok(true)
    }
}

#[async_trait::async_trait]
impl ControlProvider for Receiver {
    async fn updates_since(&self, after: u64) -> (Vec<(String, i64)>, u64) {
        (vec![], after)
    }

    async fn pex(&self, xite: &str, _: u32, _: &[PeerAddr], _: &PeerIdentity) -> Vec<PeerAddr> {
        println!("PEX {xite:?}");
        vec![]
    }

    async fn trackers(&self) -> Vec<String> {
        vec![]
    }

    async fn kad(&self, _: &[u8], _: &PeerIdentity) -> Result<Vec<u8>, String> {
        Err("fixture has no DHT".into())
    }

    async fn announce(&self, _: &[u8], _: &PeerIdentity) -> Result<Vec<u8>, String> {
        Err("fixture has no tracker".into())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let output = PathBuf::from(
        args.next()
            .ok_or("usage: mobile_peer NEW_CAPTURE_DIR [PORT]")?,
    );
    let port = args
        .next()
        .map(|arg| arg.parse::<u16>())
        .transpose()?
        .unwrap_or(38641);
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    std::fs::create_dir(&output)?;
    let receiver = Arc::new(Receiver {
        output,
        count: AtomicUsize::new(0),
    });
    let dir = tempfile::tempdir()?;
    let ctx = Arc::new(
        ServeCtx::new(
            Arc::new(Store::open(dir.path())?),
            receiver.clone(),
            epix_crypt::new_seed(),
        )
        .with_control(receiver),
    );
    println!("Listening on {}", listener.local_addr()?);
    loop {
        let (socket, _) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let Ok(link) = link::accept(Box::pin(socket)).await else {
                return;
            };
            server::serve(link.conn, link.incoming, ctx, Some(link.handshake_hash)).await;
        });
    }
}
