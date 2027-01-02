//! Authoring + diagnostics CLI actions, the EpixNet `epixnet.py <action>`
//! surface: siteCreate / siteVerify / dbRebuild / dbQuery / importBundle work
//! offline against the data dir; siteSign / sitePublish and the xite-admin
//! actions go to a running node's admin socket first and fall back to the
//! data dir when none is up; crypt* are pure key operations; peerPing
//! measures an EDX link's round-trip to a running node; siteCmd runs any WS
//! command against a running node's admin socket.
//!
//! Kept clap-free on purpose: the action name is the first argument, exactly
//! like the Python CLI, and everything else stays positional.

use std::sync::Arc;

use epix_ui::state::AppState;

/// True when `name` is a CLI action (vs a xite target to open).
pub fn is_action(name: &str) -> bool {
    matches!(
        name,
        "siteCreate"
            | "siteSign"
            | "sitePublish"
            | "siteVerify"
            | "siteList"
            | "siteDelete"
            | "siteDownload"
            | "siteSignMessage"
            | "siteSignHybridMessage"
            | "cryptHybridSign"
            | "cryptHybridVerify"
            | "dbRebuild"
            | "dbQuery"
            | "importBundle"
            | "cryptSign"
            | "cryptVerify"
            | "cryptGetPrivatekey"
            | "cryptPrivatekeyToAddress"
            | "peerPing"
            | "siteCmd"
    )
}

/// Run `action` with the remaining CLI `args`. Returns the process exit code.
pub async fn run(action: &str, args: &[String], data_root: &std::path::Path, version: &str) -> i32 {
    match dispatch(action, args, data_root, version).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{action}: {e}");
            1
        }
    }
}

/// Read one line from stdin with a prompt on stderr, so the value itself can
/// still be piped or redirected.
fn prompt_line(prompt: &str) -> Result<String, String> {
    use std::io::{BufRead, Write};
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|error| error.to_string())?;
    Ok(line.trim().to_string())
}

/// Like [`prompt_line`], with terminal echo off while typing so the secret
/// never appears on screen. Falls back to a visible read when stdin is not a
/// terminal (a pipe), which is still better than an argument: nothing is
/// recorded in shell history or exposed through `ps`.
fn prompt_secret(prompt: &str) -> Result<String, String> {
    let echo_off = std::process::Command::new("stty")
        .arg("-echo")
        .stdin(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    let read = prompt_line(prompt);
    if echo_off {
        let _ = std::process::Command::new("stty")
            .arg("echo")
            .stdin(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::null())
            .status();
        eprintln!();
    }
    read
}

/// Signing flags may appear before or after the positional arguments.
/// Reject misspelled flags rather than silently creating a classical root.
async fn site_sign(
    args: &[String],
    data_root: &std::path::Path,
    version: &str,
) -> Result<(), String> {
    let mut hybrid = false;
    let mut opts = epix_ui::SignOpts::default();
    let mut fields = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--hybrid" => hybrid = true,
            "--full" => opts.full = true,
            "--keep-missing" => opts.keep_missing_optional = true,
            flag if flag.starts_with("--") => return Err(format!("Unknown siteSign flag {flag}")),
            field => fields.push(field),
        }
    }
    let [address, rest @ ..] = fields.as_slice() else {
        return Err("usage: siteSign <address> [privatekey] [inner_path] [--full] [--keep-missing] [--hybrid]".into());
    };
    let privatekey = rest.first().filter(|k| !k.is_empty()).map(|s| (*s).to_owned());
    let inner_path = rest.get(1).copied().unwrap_or("content.json");
    if hybrid && inner_path != "content.json" {
        return Err("--hybrid enrolls a Xite root. Use content.json as the inner path.".into());
    }
    // A running node owns the EDX store and must register signed objects.
    let live_params = serde_json::json!({
        "inner_path": inner_path, "privatekey": privatekey, "hybrid": hybrid,
        "full": opts.full, "keep_missing": opts.keep_missing_optional,
    });
    if let Some(result) = admin_call(data_root, "siteSign", Some(address), live_params).await? {
        if hybrid && result != "hybrid-v1" {
            return Err("The running node did not confirm hybrid signing. Upgrade it before publishing.".into());
        }
        println!("{inner_path} signed via the running node [live]");
        return Ok(());
    }
    let state = open_authoring_state(version).await?;
    sign_offline(&state, address, privatekey, inner_path, opts, hybrid).await
}

async fn sign_offline(
    state: &AppState,
    address: &str,
    privatekey: Option<String>,
    inner_path: &str,
    opts: epix_ui::SignOpts,
    hybrid: bool,
) -> Result<(), String> {
    if !state.has_any_alias(address).await {
        return Err(format!("Xite not found: {address}"));
    }
    let content_path = state.content_inner_path(address, inner_path).await;
    let root = content_path == "content.json";
    // Match the live node's sentinel so signing a protected include never
    // requires putting a private key on the command line.
    let key = if privatekey.as_deref() == Some("stored") || (root && privatekey.is_none()) {
        Some(state.xite_privatekey(address).await.ok_or("No saved Xite private key")?)
    } else {
        privatekey
    };
    if root {
        state.sign_xite_with_hybrid(address, &key.ok_or("Missing Xite owner key")?, opts, hybrid).await?;
    } else {
        state.sign_user_content(address, &content_path, key, None).await?;
    }
    println!("{content_path} signed");
    Ok(())
}

/// Pass challenges through the same origin and role checks as the API.
/// Secret keys never appear in the argument list or command output.
async fn hybrid_challenge(
    command: &str, args: &[String], data_root: &std::path::Path, version: &str,
) -> Result<(), String> {
    let [site, purpose, message] = args else {
        return Err("Expected <xite> <purpose> <message>".into());
    };
    let params = serde_json::json!({"purpose":purpose,"message":message});
    let reply = match admin_call(data_root, command, Some(site), params.clone()).await? {
        Some(reply) => reply,
        None => {
            let state = open_state(version).await?;
            let session = epix_ui::WsSession::new_trusted(state, Some(site.clone()));
            epix_ui::CommandRegistry::with_defaults().dispatch(&session, command, &params, 1).await?
        }
    };
    println!("{reply}");
    Ok(())
}

fn verify_hybrid_challenge(args: &[String]) -> Result<(), String> {
    let [site, signer, role, purpose, message, pin, file] = args else {
        return Err("Expected <xite> <signer> <role> <purpose> <message> <expected-fingerprint> <proof.json>".into());
    };
    use std::io::Read;
    let input = std::fs::File::open(file).map_err(|e|e.to_string())?;
    let mut data = Vec::new();
    input.take(16385).read_to_end(&mut data).map_err(|e|e.to_string())?;
    if data.len() > 16384 {
        return Err("Oversized hybrid proof".into());
    }
    let packet: serde_json::Value = serde_json::from_slice(&data).map_err(|e|e.to_string())?;
    let proof: epix_crypt::hybrid::Proof = serde_json::from_value(packet["proof"].clone())
        .map_err(|_|"Invalid hybrid proof")?;
    if !proof.verify(site, signer, role, purpose, message, pin) {
        return Err("Hybrid proof verification failed".into());
    }
    println!("true");
    Ok(())
}

async fn dispatch(
    action: &str,
    args: &[String],
    data_root: &std::path::Path,
    version: &str,
) -> Result<(), String> {
    match action {
        // --- authoring (offline, against the data dir) --------------------
        "siteCreate" => {
            let state = open_authoring_state(version).await?;
            let (address, privatekey) = state.create_xite().await?;
            println!("----------------------------------------------------------------------");
            println!("Xite private key: {privatekey}");
            println!("          Back up the owner key AND the publishing master seed. Both are needed for this Xite.");
            println!("Xite address:     {address}");
            println!("----------------------------------------------------------------------");
            println!("Xite created! You can find it in {}", state.data_root_path().unwrap().join("data").join(&address).display());
            Ok(())
        }
        "siteSign" => site_sign(args, data_root, version).await,
        "sitePublish" => {
            let [address, rest @ ..] = args else {
                return Err("usage: sitePublish <address> [inner_path]".into());
            };
            let inner_path = rest.first().cloned().unwrap_or_else(|| "content.json".to_string());
            // Live path first: if a node is running it holds the single-writer
            // EDX store lock (an offline publish could not open it anyway) and
            // already has a warm swarm, so route the publish to it over the
            // admin socket. `sign:false` - the CLI signs via `siteSign`, so this
            // publishes the already-signed content.json as-is (CLI semantics).
            let live_params =
                serde_json::json!({ "inner_path": inner_path, "sign": false, "publish_status": true });
            if let Some(reply) =
                admin_call(data_root, "sitePublish", Some(address), live_params).await?
            {
                let count = confirmed_peers(&reply)?;
                println!("{inner_path} published to {count} peer(s) via the running node [live]");
                return Ok(());
            }
            // Offline path: no node running, so this command drives the publish.
            let state = open_state(version).await?;
            if !state.has_any_alias(address).await {
                return Err(format!("Xite not found: {address}"));
            }
            // Offline CLI: dial clearnet peers directly. Onion/i2p peers need
            // the node's Tor/I2P clients, so the dialable-networks filter
            // skips them here - they pull the version from the swarm on their
            // next sync instead.
            state.set_transport(std::sync::Arc::new(epix_transport::TcpTransport)).await;
            // EDX is the sole publish transport, and its fetcher is what
            // `publish()` pushes over. The long-running node installs it during
            // fileserver boot (ensure_edx_serve); this one-shot command boots no
            // fileserver, so we must open the object store + fetcher ourselves,
            // or publish() cannot confirm delivery.
            // No choker: an offline publish needs no reciprocity accounting.
            if let Some(dir) = state.data_root_path() {
                let node_key = epix_runtime::edx::node_key(&state).await;
                if epix_runtime::edx::enable_serving(&state, &dir, node_key, None)
                    .await
                    .is_none()
                {
                    return Err(
                        "could not open the EDX store (is another node instance running?)"
                            .into(),
                    );
                }
            }
            let content_path = state.content_inner_path(address, &inner_path).await;
            let delivery = state.publish_with_receipt(address, &content_path, None, true).await?;
            if delivery.queued() {
                return Err("No peer confirmed. EpixNet will retry when the node is online.".into());
            }
            let published = delivery.peers;
            if published == 0 {
                return Err("Saved locally. No peer confirmed this publication. Retry publishing.".into());
            }
            println!("{content_path} published to {published} peer(s)");
            Ok(())
        }
        "siteVerify" => {
            let [address] = args else { return Err("usage: siteVerify <address>".into()) };
            let state = open_state(version).await?;
            if !state.has_any_alias(address).await {
                return Err(format!("Xite not found: {address}"));
            }
            // The restore already verified the root signature (an invalid one
            // would not have loaded); check every declared file's bytes.
            let started = std::time::Instant::now();
            let bad = state.list_modified_files(address).await;
            let count = state
                .content(address)
                .await
                .and_then(|c| c.get("files").and_then(|f| f.as_object()).map(|m| m.len()))
                .unwrap_or(0);
            if bad.is_empty() {
                println!(
                    "[OK] {address}: {count} file(s) verified in {:.3}s",
                    started.elapsed().as_secs_f64()
                );
                Ok(())
            } else {
                for f in &bad {
                    println!("[CHANGED] {f}");
                }
                Err(format!("{} file(s) differ from the signed content.json", bad.len()))
            }
        }
        "dbRebuild" => {
            let [address] = args else { return Err("usage: dbRebuild <address>".into()) };
            let state = open_state(version).await?;
            let started = std::time::Instant::now();
            if state.rebuild_xite_db(address).await {
                println!("Db rebuilt in {:.3}s", started.elapsed().as_secs_f64());
                Ok(())
            } else {
                Err("No db for this xite (no dbschema.json?)".into())
            }
        }
        "dbQuery" => {
            let [address, query] = args else {
                return Err("usage: dbQuery <address> <sql>".into());
            };
            let state = open_state(version).await?;
            let rows = state.db_query(address, query, &serde_json::Value::Null).await?;
            println!("{}", serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?);
            Ok(())
        }
        "importBundle" => {
            let [path] = args else { return Err("usage: importBundle <bundle.zip>".into()) };
            let state = open_state(version).await?;
            let imported = state.import_bundle(std::path::Path::new(path)).await?;
            for address in &imported {
                println!("Imported {address}");
            }
            println!("{} xite(s) imported", imported.len());
            Ok(())
        }

        // --- xite admin: one path, run live via the admin socket when the node
        // is up, else the offline data-dir equivalent. `siteList` takes no arg;
        // the others take an address.
        "siteList" | "siteDelete" | "siteDownload" => {
            let address = if action == "siteList" {
                String::new()
            } else {
                let [a] = args else { return Err(format!("usage: {action} <address>")) };
                a.clone()
            };
            // The live command name and its params (siteDownload maps to siteAdd).
            let (live_cmd, params) = match action {
                "siteList" => ("siteList", serde_json::json!({})),
                "siteDelete" => ("siteDelete", serde_json::json!({ "address": address })),
                _ => ("siteAdd", serde_json::json!({ "address": address })),
            };
            match admin_call(data_root, live_cmd, None, params).await? {
                Some(reply) => match action {
                    "siteList" => {
                        let xites = reply.as_array().map(Vec::as_slice).unwrap_or_default();
                        for s in xites {
                            let addr = s.get("address").and_then(|v| v.as_str()).unwrap_or("?");
                            let peers = s.get("peers").and_then(|v| v.as_i64()).unwrap_or(0);
                            println!("{addr}  ({peers} peers)");
                        }
                        println!("{} xite(s) [live]", xites.len());
                    }
                    "siteDelete" => println!("Deleted {address} [live]"),
                    _ => println!("Downloading {address} [live] - watch the node log"),
                },
                None => {
                    let state = open_state(version).await?;
                    match action {
                        "siteList" => {
                            let xites = state.xite_addresses().await;
                            for addr in &xites {
                                println!("{addr}");
                            }
                            println!("{} xite(s) [offline]", xites.len());
                        }
                        "siteDelete" => {
                            if !state.try_remove_xite(&address).await? {
                                return Err(format!("Unknown xite: {address}"));
                            }
                            println!("Deleted {address} [offline]");
                        }
                        // No network stack offline: register it so the node
                        // clones it on the next start.
                        _ => {
                            state.register_for_download(&address).await?;
                            println!("Queued {address}; downloads on next start [offline]");
                        }
                    }
                }
            }
            Ok(())
        }

        // Sign an arbitrary message AS THE XITE, proving control of its
        // address (answering an ownership challenge, say). Resolution order
        // keeps the key out of reach: a running node signs with the key it
        // already holds, then this data dir's stored key, and only if neither
        // has it does it ask - on stdin, never as an argument, because
        // arguments land in shell history and are visible in `ps`.
        "siteSignMessage" => {
            let [address, rest @ ..] = args else {
                return Err("usage: siteSignMessage <address> [message]".into());
            };
            if epix_crypt::is_pq_xite(address) {
                return Err("Use siteSignHybridMessage for this Xite's ownership proof".into());
            }
            let message = match rest.first() {
                Some(m) if !m.is_empty() => m.clone(),
                _ => prompt_line("Message to sign: ")?,
            };
            let params = serde_json::json!({ "message": message });
            match admin_call(data_root, "siteSignMessage", Some(address), params).await {
                Ok(Some(reply)) => {
                    println!("{}", reply.as_str().unwrap_or_default());
                    return Ok(());
                }
                Ok(None) => {
                    let state = open_state(version).await?;
                    if let Some(key) = state.xite_privatekey(address).await {
                        println!("{}", epix_crypt::sign(&message, &key).map_err(|e| e.to_string())?);
                        return Ok(());
                    }
                }
                // Node is up but holds no key for this xite: ask for one.
                Err(_) => {}
            }
            let key = prompt_secret(
                "Xite private key (hidden, not saved to shell history): ",
            )?;
            if key.is_empty() {
                return Err("no private key given".into());
            }
            println!("{}", epix_crypt::sign(&message, &key).map_err(|e| e.to_string())?);
            Ok(())
        }

        // --- key operations (no node, no data dir) -------------------------
        "cryptHybridSign" => hybrid_challenge("hybridSign", args, data_root, version).await,
        "siteSignHybridMessage" => hybrid_challenge(action, args, data_root, version).await,
        "cryptHybridVerify" => verify_hybrid_challenge(args),
        "cryptSign" => {
            let [message, privatekey] = args else {
                return Err("usage: cryptSign <message> <privatekey>".into());
            };
            println!("{}", epix_crypt::sign(message, privatekey).map_err(|e| e.to_string())?);
            Ok(())
        }
        "cryptVerify" => {
            let [message, sign, address] = args else {
                return Err("usage: cryptVerify <message> <sign> <address>".into());
            };
            println!("{}", epix_crypt::verify(message, address, sign));
            Ok(())
        }
        "cryptGetPrivatekey" => {
            let [master_seed, rest @ ..] = args else {
                return Err("usage: cryptGetPrivatekey <master_seed> [site_address_index]".into());
            };
            if master_seed.len() != 64 {
                return Err(format!(
                    "Invalid master seed length: {} (required: 64)",
                    master_seed.len()
                ));
            }
            let index: u64 = rest
                .first()
                .map(|s| s.parse().map_err(|_| "index must be a number".to_string()))
                .transpose()?
                .unwrap_or(0);
            println!(
                "Requested private key: {}",
                epix_crypt::hd_privatekey(master_seed, index).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "cryptPrivatekeyToAddress" => {
            let [privatekey] = args else {
                return Err("usage: cryptPrivatekeyToAddress <privatekey>".into());
            };
            println!(
                "{}",
                epix_crypt::privatekey_to_address(privatekey).map_err(|e| e.to_string())?
            );
            Ok(())
        }

        // --- run any WS command against a running node, bound to one xite ---
        // Per-xite commands (feedItemQuery, feedSegmentSearch, dbQuery, ...)
        // read their target from the CONNECTION, not from params, so they are
        // unreachable without a bound xite. The admin socket binds one from the
        // request's `xite` key; this exposes that from the shell.
        "siteCmd" => {
            let (address, cmd, params_raw) = match args {
                [a, c] => (a, c, "{}"),
                [a, c, p] => (a, c, p.as_str()),
                _ => return Err("usage: siteCmd <address> <command> [json-params]".into()),
            };
            let params: serde_json::Value = serde_json::from_str(params_raw)
                .map_err(|e| format!("params must be JSON: {e}"))?;
            match admin_call(data_root, cmd, Some(address), params).await? {
                Some(reply) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&reply).unwrap_or_else(|_| reply.to_string())
                    );
                    Ok(())
                }
                // Unlike the xite-admin actions there is no offline equivalent:
                // these commands read live node state.
                None => Err("node is not running (no admin socket)".into()),
            }
        }

        // --- peer diagnostics (an EDX link to a running node) --------------
        "peerPing" => {
            let [ip, port] = args else { return Err("usage: peerPing <ip> <port>".into()) };
            let conn = connect(ip, port).await?;
            for _ in 0..5 {
                let rtt = conn.ping().await.map_err(|e| e.to_string())?;
                println!("Response time: {:.3}ms", rtt.as_secs_f64() * 1000.0);
            }
            Ok(())
        }
        _ => Err("unknown action".into()),
    }
}

/// Send one command to the running node's admin socket, if it is up.
///
/// `Ok(None)` means the node is not running (no socket to connect to), so the
/// caller falls back to an offline data-dir operation. `Ok(Some(value))` is the
/// command's result. A command-level failure comes back as `Err`.
///
/// Windows has no admin socket (the server side is Unix-only), so this always
/// reports the node as absent and the caller takes the offline path.
#[cfg(not(unix))]
async fn admin_call(
    _data_root: &std::path::Path,
    _cmd: &str,
    _xite: Option<&str>,
    _params: serde_json::Value,
) -> Result<Option<serde_json::Value>, String> {
    Ok(None)
}

/// `xite` binds the trusted session to a xite, needed by commands that resolve
/// their target from the connection (e.g. `sitePublish`); pass `None` for
/// commands that carry the address in `params` (siteList/siteDelete/...).
#[cfg(unix)]
async fn admin_call(
    data_root: &std::path::Path,
    cmd: &str,
    xite: Option<&str>,
    params: serde_json::Value,
) -> Result<Option<serde_json::Value>, String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let path = data_root.join("admin.sock");
    let mut stream = match tokio::net::UnixStream::connect(&path).await {
        Ok(s) => s,
        Err(_) => {
            // A node whose data dir cannot host unix sockets (network share)
            // binds in the temp dir and records where in admin.sock.path.
            let redirected = tokio::fs::read_to_string(data_root.join("admin.sock.path"))
                .await
                .ok()
                .map(|p| p.trim().to_string());
            match redirected {
                Some(p) => match tokio::net::UnixStream::connect(&p).await {
                    Ok(s) => s,
                    Err(_) => return Ok(None), // node not running -> offline path
                },
                None => return Ok(None),
            }
        }
    };
    let mut req_obj = serde_json::json!({ "cmd": cmd, "params": params });
    if let Some(x) = xite {
        req_obj["xite"] = serde_json::Value::String(x.to_string());
    }
    let req = req_obj.to_string();
    stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    stream.write_all(b"\n").await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    let (r, _w) = stream.into_split();
    let mut line = String::new();
    BufReader::new(r).read_line(&mut line).await.map_err(|e| e.to_string())?;
    let reply: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("bad admin reply: {e}"))?;
    // A transport/protocol error, or the EpixNet convention where a command
    // failure comes back as a result of `{"error": …}`.
    if let Some(err) = reply.get("error").and_then(|v| v.as_str()) {
        return Err(err.to_string());
    }
    let result = reply.get("result").cloned().unwrap_or(serde_json::Value::Null);
    if let Some(err) = result.get("error").and_then(|v| v.as_str()) {
        return Err(err.to_string());
    }
    Ok(Some(result))
}

// An older running node also returned "ok" on a local-only publish.
// Require the explicit peer count so a mixed-version CLI cannot report a false success.
fn confirmed_peers(reply: &serde_json::Value) -> Result<u64, String> {
    if reply["queued"] == true {
        return Err("No peer confirmed yet. EpixNet will retry automatically.".into());
    }
    if reply == "ok" {
        return Err("The running node cannot confirm delivery. Update the node and retry.".into());
    }
    reply["peers"]
        .as_u64()
        .filter(|count| *count > 0 && reply["published"] == true)
        .ok_or_else(|| "No peer confirmed this publication. Retry publishing.".into())
}

/// Open the node state offline: data dir + user + the served-xite registry.
async fn open_state(version: &str) -> Result<Arc<AppState>, String> {
    // The root captured for live admin dispatch can become stale if a move
    // commits while this action waits. Resolve and lock the selected root now.
    open_prepared_state(version, epix_node::prepare_data_root()?).await
}

/// [`open_state`] for offline actions that commit a signed root manifest: a
/// data dir the node has run on holds a persistent EDX Store, and a root
/// promotion is refused until it is active (the CLI otherwise leaves a stub
/// xite with an unsigned content.json behind).
async fn open_authoring_state(version: &str) -> Result<Arc<AppState>, String> {
    let state = open_state(version).await?;
    activate_store(&state).await?;
    Ok(state)
}

async fn activate_store(state: &Arc<AppState>) -> Result<(), String> {
    if let Some(dir) = state.data_root_path() {
        epix_runtime::edx::activate_existing_store(state, &dir).await?;
    }
    Ok(())
}

async fn open_prepared_state(
    version: &str,
    lease: Arc<epix_ui::data_relocation::DataRootLease>,
) -> Result<Arc<AppState>, String> {
    let state = AppState::with_data_dir_leased(version, lease);
    state.restore_xites().await;
    Ok(state)
}

/// Bring up an EDX link to a clearnet peer: dial, exchange the magic, run the
/// Noise handshake. No Hello is sent - a frame-level ping needs no identity,
/// so this measures the link itself.
async fn connect(ip: &str, port: &str) -> Result<epix_edx::conn::Conn, String> {
    use epix_transport::Transport;
    let addr = epix_core::PeerAddr::parse(&format!("{ip}:{port}"))
        .map_err(|e| format!("bad peer address: {e}"))?;
    let stream =
        epix_transport::TcpTransport.dial(&addr).await.map_err(|e| e.to_string())?;
    let link = epix_edx::link::dial(stream).await.map_err(|e| e.to_string())?;
    Ok(link.conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_publish_requires_confirmed_peers() {
        use serde_json::json;
        for reply in [
            json!("ok"),
            json!(null),
            json!({"published": true, "peers": 0}),
            json!({"published": false, "peers": 1}),
            json!({"published": true, "peers": "1"}),
        ] {
            assert!(confirmed_peers(&reply).is_err());
        }
        assert!(confirmed_peers(&json!({"queued":true, "published":false, "peers":0}))
            .unwrap_err().contains("automatically"));
        assert_eq!(confirmed_peers(&json!({"published":true, "peers":1})), Ok(1));
    }

    async fn open_fixture_state(root: &std::path::Path) -> Result<Arc<AppState>, String> {
        let lease = epix_ui::data_relocation::DataRootLease::acquire(root)
            .map_err(|e| e.to_string())?;
        open_prepared_state("test", Arc::new(lease)).await
    }

    /// The offline authoring cycle: create, edit, sign with the saved key,
    /// verify clean, tamper, verify dirty.
    #[tokio::test]
    async fn create_sign_verify_cycle() {
        let root = tempfile::tempdir().unwrap();
        let state = open_fixture_state(root.path()).await.unwrap();
        let (address, _privatekey) = state.create_xite().await.unwrap();
        assert!(state.has_xite(&address).await);
        assert!(state.xite_privatekey(&address).await.is_some(), "key saved for later signs");
        assert!(state.list_modified_files(&address).await.is_empty(), "fresh xite verifies");

        // Edit + re-sign via the same paths the CLI uses.
        let dir = state.xite_dir(&address).unwrap();
        std::fs::write(dir.join("index.html"), b"<h1>edited</h1>").unwrap();
        assert_eq!(state.list_modified_files(&address).await, vec!["index.html".to_string()]);
        let key = state.xite_privatekey(&address).await.unwrap();
        state.sign_xite(&address, &key).await.unwrap();
        assert!(state.list_modified_files(&address).await.is_empty(), "signed clean again");

        // A second state over the same data dir restores the xite (what a
        // fresh CLI invocation does).
        assert!(open_fixture_state(root.path()).await.is_err(), "offline writers need exclusive ownership");
        drop(state);
        let state2 = open_fixture_state(root.path()).await.unwrap();
        assert!(state2.has_xite(&address).await, "registry persisted");
    }

    #[tokio::test]
    async fn site_create_enrolls_both_keys_and_reuses_them_after_restart() {
        let root = tempfile::tempdir().unwrap();
        let state = open_fixture_state(root.path()).await.unwrap();
        let (address, _) = state.create_xite().await.unwrap();
        let path = state.xite_dir(&address).unwrap().join("content.json");
        let read = || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap();
        assert!(epix_crypt::is_pq_xite(&address));
        assert_eq!(read()["epix_publisher"]["v"], 2);
        let original = read()["epix_publisher"].clone();
        sign_offline(&state, &address, None, "content.json", Default::default(), true).await.unwrap();
        let pinned = read();
        assert_eq!(original, pinned["epix_publisher"]);
        assert_eq!(pinned["address"], address);
        assert!(pinned["epix_publisher"]["ml_dsa_65"].is_string());
        assert!(pinned["signs"][&address].as_str().unwrap().starts_with("hybrid-v1:"));
        drop(state);

        let mut draft = pinned.clone();
        draft["title"] = serde_json::json!("An offline edit");
        std::fs::write(&path, serde_json::to_vec(&draft).unwrap()).unwrap();
        let state = open_fixture_state(root.path()).await.unwrap();
        sign_offline(&state, &address, None, "content.json", Default::default(), false).await.unwrap();
        let updated = read();
        assert_eq!(updated["title"], "An offline edit");
        assert_eq!(updated["address"], address);
        assert_eq!(updated["epix_publisher"], pinned["epix_publisher"]);
        assert_ne!(updated["signs"], pinned["signs"]);
    }

    /// A data dir the node has run on holds a persistent EDX Store. An
    /// offline siteCreate there used to leave a stub xite with an unsigned
    /// content.json ("Persistent Store must finish activation before a root
    /// promotion"); the authoring state activates the Store first.
    #[tokio::test]
    async fn create_signs_the_root_in_a_data_dir_with_a_store() {
        let root = tempfile::tempdir().unwrap();
        let cfg = epix_blob::store::StoreConfig {
            xite_root: Some(root.path().join("data")),
            ..Default::default()
        };
        drop(epix_blob::store::Store::open_with(&root.path().join("edx-store"), cfg).unwrap());
        assert!(root.path().join("edx-store/index.redb").is_file());

        // Without activation the root promotion is refused.
        let state = open_fixture_state(root.path()).await.unwrap();
        assert!(state.create_xite().await.is_err(), "the dormant Store gates the commit");
        drop(state);

        let state = open_fixture_state(root.path()).await.unwrap();
        activate_store(&state).await.unwrap();
        let (address, _privatekey) = state.create_xite().await.unwrap();
        let bytes = std::fs::read(state.xite_dir(&address).unwrap().join("content.json")).unwrap();
        let content: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(epix_content_signed(&content, &address), "{content}");
        assert!(state.list_modified_files(&address).await.is_empty(), "fresh xite verifies");
    }

    fn epix_content_signed(content: &serde_json::Value, address: &str) -> bool {
        content.get("signs").and_then(|signs| signs.get(address)).is_some()
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn offline_action_reselects_root_after_a_completed_move() {
        const WORKER: &str = "EPIX_CLI_RELOCATION_WORKER";
        if let Some(base) = std::env::var_os(WORKER) {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let captured = epix_ui::paths::default_data_root();
                let conf = epix_ui::paths::default_conf_path();
                let state = open_fixture_state(&captured).await.unwrap();
                state.set_data_dir_conf(&conf);
                let target = std::path::Path::new(&base).join("moved");
                state.set_data_dir(target.to_str().unwrap()).await.unwrap();
                drop(state);
                let moved = epix_ui::data_relocation::prepare_startup(&conf, &captured).unwrap();
                drop(moved);
                let old_registry = std::fs::read(captured.join("private/xites.json")).ok();
                let address = epix_ui::DASHBOARD_XITE_ADDRESS.to_string();
                // Simulate an action paused after capturing the old admin root.
                dispatch("siteDownload", &[address.clone()], &captured, "test").await.unwrap();
                assert_eq!(std::fs::read(captured.join("private/xites.json")).ok(), old_registry);
                let registry = std::fs::read_to_string(target.join("private/xites.json")).unwrap();
                assert!(registry.contains(&address));
            });
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "actions::tests::offline_action_reselects_root_after_a_completed_move"])
            .env(WORKER, base.path())
            .env("XDG_DATA_HOME", base.path().join("app"))
            .env("APPDATA", base.path().join("app"))
            .env_remove("EPIX_DATA_DIR")
            .status().unwrap();
        assert!(status.success());
    }

    #[test]
    fn crypt_round_trips() {
        let key = epix_crypt::new_seed();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        let sig = epix_crypt::sign("hello epix", &key).unwrap();
        assert!(epix_crypt::verify("hello epix", &address, &sig));
        assert!(!epix_crypt::verify("hello epi", &address, &sig));
        // HD derivation is deterministic per (seed, index).
        let a = epix_crypt::hd_privatekey(&epix_crypt::new_seed(), 5).unwrap();
        assert!(!a.is_empty());
    }

}
