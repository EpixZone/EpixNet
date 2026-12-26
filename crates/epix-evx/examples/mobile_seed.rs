//! Generate a new, disposable emulator profile with one signed EVX job.
//! The guest only returns 42. No signing key is copied to the profile.
//! Usage: cargo run -p epix-evx --example mobile_seed -- NEW_DIRECTORY [PORT]

use epix_evx::{EvxService, GrantMode, GrantRequest, Shown};
use epix_ui::{AppState, XiteEntry};
use epix_xite::XiteStorage;
use serde_json::json;
use std::{fs, path::PathBuf};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let output = PathBuf::from(
        args.next()
            .ok_or("usage: mobile_seed NEW_DIRECTORY [PORT]")?,
    );
    let port = args
        .next()
        .map(|arg| arg.parse::<u16>())
        .transpose()?
        .unwrap_or(38641);
    let endpoint = format!("127.0.0.1:{port}");

    // Never overlay an existing node or export the generated node's own user.
    fs::create_dir(&output)?;
    let scratch = tempfile::tempdir()?;
    let app = AppState::with_data_dir("mobile-fixture", scratch.path());
    let key = epix_crypt::new_seed();
    let xite = epix_crypt::privatekey_to_address(&key)?;
    let public = output.join("data").join(&xite);
    fs::create_dir_all(&public)?;
    let storage = XiteStorage::new(public);
    let wasm = include_bytes!("../../../fuzz/corpus/wasm_profile/valid-core.wasm");
    let index = b"<!doctype html><title>EVX mobile fixture</title>";
    storage.write("calc.wasm", wasm)?;
    storage.write("index.html", index)?;
    let mut content = json!({
        "address": xite, "title": "EVX mobile fixture", "modified": 1_700_000_000.0,
        "files": {
            "calc.wasm": { "size": wasm.len(), "sha512": XiteStorage::hash_bytes(wasm) },
            "index.html": { "size": index.len(), "sha512": XiteStorage::hash_bytes(index) }
        },
        "evx": {
            "version": 1,
            "programs": {"calc": {
                "runtime_profile": "wasm-core-v1", "entry": "calc.wasm",
                "allow_run_once": false, "capabilities": []
            }},
            "jobs": {"sync": {
                "program": "calc", "max_concurrency": 1,
                "schedule": { "type": "interval", "seconds": 60, "anchor": "unix_epoch", "missed": "skip" }
            }}
        }
    });
    epix_content::sign(&mut content, &key)?;
    storage.write(
        "content.json",
        epix_content::dumps_content(&content).as_bytes(),
    )?;
    app.add_xite(
        &xite,
        XiteEntry {
            storage,
            content: Some(content),
        },
    )
    .await;
    app.persist_xites().await;

    // Exercise the normal inspection and grant checks without starting a
    // desktop scheduler. Export only the never-run SQLite state into a new
    // mobile tree, leaving desktop lifecycle and backend markers behind.
    let service = EvxService::for_node(&app, None)?;
    let view = service.inspect(&app, &xite).await?;
    assert!(view.requested_capabilities().is_empty());
    service
        .grant(
            &app,
            GrantRequest {
                source_digest: None,
                xite: xite.clone(),
                declaration_digest: view.digest.clone(),
                mode: GrantMode::Enable,
                #[cfg(mobile_evx)]
                allow_network: false,
                #[cfg(mobile_evx)]
                persistent_storage: false,
                program: None,
                limits: None,
                label: None,
                shown: Some(Shown::of(&view)),
            },
        )
        .await?;
    assert_eq!(service.durable().jobs(&xite)?.len(), 1);
    let sqlite = service.state_path();
    drop(service);

    let private = output.join("private");
    let evx = private.join("evx");
    fs::create_dir_all(&evx)?;
    fs::copy(
        scratch.path().join("private/xites.json"),
        private.join("xites.json"),
    )?;
    // Beacon supplements configured trackers with its own public defaults.
    // Keep the test profile's EpixNet discovery on loopback.
    fs::write(
        private.join("config.json"),
        json!({
            "trackers": format!("epix://{endpoint}"), "i2p": "disable", "tor": "disable",
            "plugins_disabled": ["Beacon", "AnnounceShare", "AnnounceLocal"],
            "tracker": "disable",
            "fileserver_port": 0, "local_discovery": false, "xid_lc_enabled": false
        })
        .to_string(),
    )?;
    fs::write(
        private.join("peers.json"),
        json!({ (xite.clone()): [endpoint] }).to_string(),
    )?;
    fs::copy(sqlite, evx.join("state.sqlite"))?;
    fs::write(
        evx.join("backend.json"),
        br#"{"version":1,"profile":"mobile-wasmi-v1"}"#,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for directory in [&private, &evx] {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
        }
        for file in ["state.sqlite", "backend.json"] {
            fs::set_permissions(evx.join(file), fs::Permissions::from_mode(0o600))?;
        }
    }
    let restored = evx_state::DurableState::open(evx.join("state.sqlite"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    assert_eq!(restored.due_jobs(now)?.len(), 1);
    assert!(restored.runs(&xite)?.is_empty());
    println!("{xite}");
    Ok(())
}
