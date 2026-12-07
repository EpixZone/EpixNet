//! "Name not found" is the one answer a chain REST endpoint can give with no
//! proof behind it (the xID tree has no non-membership proof). It must not be
//! able to override an identity this node already proved against the pinned
//! validator set: names are never removed from the chain, so a not-found for
//! a proven name is a hostile or misrouted endpoint, not the chain's answer.
//!
//! One test, in its own binary: it installs process-global trust state (pin,
//! checkpoint, durable cache path, endpoint list) through the public API the
//! node uses at boot.

use std::io::{Read as _, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use epix_chain::{xid_signers, ChainError, Identity};

/// A chain REST endpoint that answers every request with the response set
/// last, and records the paths it was asked for.
struct RestMock {
    url: String,
    response: Arc<Mutex<(String, String)>>,
    paths: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl RestMock {
    fn spawn() -> Self {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let response = Arc::new(Mutex::new((
            "503 Service Unavailable".to_string(),
            String::new(),
        )));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (served, asked, stopped) = (response.clone(), paths.clone(), stop.clone());
        let worker = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0u8; 2048];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                asked.lock().unwrap().push(path);
                let (status, body) = served.lock().unwrap().clone();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self {
            url,
            response,
            paths,
            stop,
            worker: Some(worker),
        }
    }

    fn respond(&self, status: &str, body: &str) {
        *self.response.lock().unwrap() = (status.to_string(), body.to_string());
    }

    fn asked_for(&self, path: &str) -> usize {
        self.paths
            .lock()
            .unwrap()
            .iter()
            .filter(|asked| asked.as_str() == path)
            .count()
    }
}

impl Drop for RestMock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[tokio::test]
async fn unproven_not_found_cannot_override_a_proven_identity() {
    // The shared resolver must follow the configured endpoint list below.
    std::env::remove_var("EPIX_XID_RPC_URL");
    let dir = tempfile::tempdir().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Trust as a booted node has it: a pin inside its window and the durable
    // checkpoint, whose floor sits at the pin height (42).
    let pin = serde_json::json!({
        "chain_id": "epix_1916-1",
        "pinned_at_height": 42,
        "pinned_at_unix": now,
        "validators": [{
            "valcons": "epixvalcons1hardening",
            "pubkey": "01".repeat(32),
            "voting_power": 1
        }]
    });
    epix_chain::install_finality_pin(&serde_json::to_vec(&pin).unwrap()).unwrap();
    epix_chain::configure_finality_checkpoint(dir.path().join("xid_finality_checkpoint.json"))
        .unwrap();

    // The durable signer cache as an earlier session left it: alice.epix was
    // chain-proven at height 42, which the checkpoint covers.
    let alice = Identity {
        address: "epix1alicesigner".to_string(),
        label: String::new(),
        active: true,
        revoked_at: 0,
        revoked_at_time: 0,
        rln_commitment: String::new(),
    };
    let durable = dir.path().join("xid_signers.json");
    xid_signers::set_durable_cache_path(durable.clone());
    std::fs::write(
        &durable,
        serde_json::to_vec(&serde_json::json!({
            "alice.epix": {
                "identities": [alice.clone()],
                "height": 42,
                "digest": "11".repeat(32)
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let endpoint = RestMock::spawn();
    epix_chain::set_chain_rpc_urls(std::slice::from_ref(&endpoint.url));
    let proven = Some((vec![alice.clone()], true));

    // The attack: the endpoint claims the proven name does not exist.
    endpoint.respond(
        "200 OK",
        r#"{"code":5,"message":"name not found","details":[]}"#,
    );
    let attacked = xid_signers::resolve_identities_or_cached("alice", "epix").await;
    // A name this node never proved: not found stays the answer.
    let unknown = xid_signers::resolve_identities_or_cached("nobody", "epix").await;

    // The same verdict from a misrouted proxy, for every name at once.
    endpoint.respond("502 Bad Gateway", r#"{"message":"Route not found"}"#);
    let misrouted = xid_signers::resolve_identities_or_cached("alice", "epix").await;

    // Control, asked last because a transport failure starts the endpoint
    // outage cooldown: a plain outage serves the proven entry. This is what
    // shows the fixture above is a valid, checkpoint-covered cache entry.
    endpoint.respond("500 Internal Server Error", "oops");
    let outage = xid_signers::resolve_identities_or_cached("alice", "epix").await;

    assert_eq!(
        endpoint.asked_for("/xid/v1/resolve_with_proof/epix/alice"),
        3,
        "every alice lookup reached the endpoint"
    );
    assert_eq!(
        outage.ok(),
        proven,
        "control: an outage is answered from the proven cache"
    );
    assert!(
        matches!(unknown, Err(ChainError::NotFound(_))),
        "a name with no proven entry is still reported not found: {unknown:?}"
    );
    assert!(
        attacked.as_ref().ok() == proven.as_ref() && misrouted.as_ref().ok() == proven.as_ref(),
        "an unproven not-found overrode the identity proven at height 42.\n\
         answer to {{\"code\":5,\"message\":\"name not found\"}} (HTTP 200): {attacked:?}\n\
         answer to {{\"message\":\"Route not found\"}} (HTTP 502): {misrouted:?}"
    );
}
