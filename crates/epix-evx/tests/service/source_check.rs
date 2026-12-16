//! Source verification is independent from both publisher signatures and grants.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};

const SOURCE: &str = "export function run(): i32 { return 42; }";
const RECIPE: &[u8] = include_bytes!("../../../../tools/evx-compiler/example/build.json");
// The optimized module emitted by the pinned compiler for SOURCE.
const SIMPLE: &str = r#"(module (memory 0) (func (export "run") (result i32) i32.const 42) (export "memory" (memory 0)))"#;

fn publish(f: &Fixture, source: &str, wasm: &[u8], revision: u64) {
    let storage = XiteStorage::new(f.served_root());
    let mut root = f.xite.content.clone();
    for (path, bytes) in [
        ("evx/main.ts", source.as_bytes()),
        ("evx/build.json", RECIPE),
        (ENTRY_PATH, wasm),
    ] {
        storage.write(path, bytes).unwrap();
        root["files"][path] = json!({"size":bytes.len(), "sha512":XiteStorage::hash_bytes(bytes)});
    }
    root["modified"] = json!(MODIFIED as u64 + revision);
    epix_content::sign(&mut root, &f.xite.key).unwrap();
    storage
        .write(
            "content.json",
            epix_content::dumps_content(&root).as_bytes(),
        )
        .unwrap();
}

fn params(wasm: &[u8]) -> Value {
    json!({"compiler_sha256":epix_ui::evx_compiler_hash(), "wasm_b64":STANDARD.encode(wasm)})
}

fn check(wasm: &[u8], input: &Value) -> Value {
    let mut p = params(wasm);
    p["program"] = json!(PROGRAM);
    p["fingerprint"] = input["fingerprint"].clone();
    p
}

async fn source(f: &Fixture) -> Value {
    f.chrome("evxSource", json!({"program":PROGRAM}))
        .await
        .unwrap()
}

#[tokio::test]
async fn signed_inputs_change_independently_of_the_declaration_and_stale_results_are_rejected() {
    let f = Fixture::without_scheduler(Options::default()).await;
    assert_eq!(source(&f).await["status"], "unavailable");
    let wasm = wat::parse_str(SIMPLE).unwrap();
    let changed = wat::parse_str(SIMPLE.replace("42", "43")).unwrap();
    publish(&f, SOURCE, &wasm, 1);
    let input = source(&f).await;
    assert_eq!(input["source"], SOURCE);
    assert_eq!(input["status"], "unverified");
    assert_eq!(input["source_path"], "evx/main.ts");
    assert!(input["sdk"].as_str().unwrap().contains("expectReply"));
    let build = f.chrome("evxCheckBuild", params(&wasm)).await.unwrap();
    assert_eq!(build["wasm_sha256"], input["wasm_sha256"]);
    assert_eq!(source(&f).await["status"], "unverified");
    f.refused("evxCheckBuild", params(b"invalid"), "Unsupported EVX Wasm")
        .await;
    let bad_import = wat::parse_str(r#"(module (import "env" "abort" (func)))"#).unwrap();
    f.refused("evxCheckBuild", params(&bad_import), "unsupported import")
        .await;
    let wrong = f
        .chrome("evxCheckBuild", check(&changed, &input))
        .await
        .unwrap();
    assert_eq!(wrong["status"], "mismatch");
    assert_eq!(source(&f).await["status"], "mismatch");
    let result = f
        .chrome("evxCheckBuild", check(&wasm, &input))
        .await
        .unwrap();
    assert_eq!(result["status"], "verified");
    assert_eq!(result["rebuilt_sha256"], input["wasm_sha256"]);
    assert!(f
        .service
        .durable()
        .xite_grant(&f.address)
        .unwrap()
        .is_none());
    assert!(f.service.durable().runs(&f.address).unwrap().is_empty());
    let shown = f.chrome("evxInspect", json!({})).await.unwrap();
    assert_eq!(
        shown["declaration"]["programs"][PROGRAM]["source"]["status"],
        "verified"
    );
    let mut grant = f.enable_params().await;
    grant["source_digest"] = shown["source_digest"].clone();
    let storage = XiteStorage::new(f.served_root());
    storage
        .write("evx/main.ts", SOURCE.replace("42", "43").as_bytes())
        .unwrap();
    assert_ne!(
        f.chrome("evxInspect", json!({})).await.unwrap()["declaration"]["programs"][PROGRAM]
            ["source"]["status"],
        "verified"
    );
    f.refused("evxSource", json!({"program":PROGRAM}), "signed root")
        .await;
    publish(&f, &format!("// Edit\n{SOURCE}"), &wasm, 2);
    let current = source(&f).await;
    assert_ne!(current["fingerprint"], input["fingerprint"]);
    assert_eq!(current["status"], "unverified");
    assert_eq!(
        f.chrome("evxInspect", json!({})).await.unwrap()["declaration_digest"],
        f.digest
    );
    f.refused("evxGrant", grant, "inspect again").await;
    f.refused("evxCheckBuild", check(&wasm, &input), "changed")
        .await;
    f.refused(
        "evxSource",
        json!({"program":PROGRAM,"fingerprint":input["fingerprint"]}),
        "changed",
    )
    .await;
    f.chrome("evxCheckBuild", check(&wasm, &current))
        .await
        .unwrap();
    publish(&f, &format!("// Edit\n{SOURCE}"), &changed, 3);
    assert_eq!(source(&f).await["status"], "unverified");
    f.refused("evxCheckBuild", check(&changed, &current), "changed")
        .await;
}

#[tokio::test]
async fn only_the_local_wrapper_can_submit_a_build_and_pages_cannot_relax_policy() {
    let f = Fixture::without_scheduler(Options::default()).await;
    let wasm = wat::parse_str(SIMPLE).unwrap();
    publish(&f, SOURCE, &wasm, 1);
    let input = source(&f).await;
    let mut build = check(&wasm, &input);
    let policy = json!({"required":true});
    for (name, p) in [("evxCheckBuild", &build), ("evxSetSourcePolicy", &policy)] {
        assert!(f
            .call(&f.page(), name, p.clone(), WRAPPER_ID_BASE)
            .await
            .is_err());
        assert!(f.call(&f.wrapper(), name, p.clone(), 2).await.is_err());
        assert!(f
            .call(&f.wrapper(), "as", json!([f.address, name, p]), 3)
            .await
            .is_err());
    }
    assert!(f
        .call(&f.operator(), "evxCheckBuild", build.clone(), 1)
        .await
        .is_err());
    for (caller, id) in [(f.operator(), 1), (f.wrapper(), WRAPPER_ID_BASE)] {
        let rebound = json!([f.address, "evxCheckBuild", build]);
        assert!(f
            .call(&caller, "as", rebound, id)
            .await
            .unwrap_err()
            .contains("through as"));
    }
    build["compiler_sha256"] = json!("0".repeat(64));
    f.refused("evxCheckBuild", build, "compiler changed").await;
    f.refused(
        "evxSource",
        json!({"program":PROGRAM,"xite":"other"}),
        "bound",
    )
    .await;
    f.refused(
        "evxSource",
        json!({"program":PROGRAM,"path":"index.html"}),
        "unknown field",
    )
    .await;
    assert_eq!(source(&f).await["status"], "unverified");
    assert!(
        !f.service
            .durable()
            .source_policy(&f.address)
            .unwrap()
            .required
    );
    f.state.config_set("ui_restrict", json!(true)).await;
    for (name, p) in [
        ("evxCheckBuild", check(&wasm, &input)),
        ("evxSetSourcePolicy", policy),
        ("evxSource", json!({"program":PROGRAM})),
    ] {
        assert!(f.chrome(name, p).await.is_err());
    }
    let public = f.chrome("evxInspect", json!({})).await.unwrap();
    assert!(public.get("require_verified_source").is_none());
    assert!(public["declaration"]["programs"][PROGRAM]
        .get("source")
        .is_none());
}

#[tokio::test]
async fn changing_the_source_requirement_invalidates_an_open_grant_prompt() {
    let f = Fixture::without_scheduler(Options::default()).await;
    let wasm = wat::parse_str(SIMPLE).unwrap();
    publish(&f, SOURCE, &wasm, 1);
    f.chrome("evxSetSourcePolicy", json!({"required":true}))
        .await
        .unwrap();
    let input = source(&f).await;
    let mut grant = f.enable_params().await;
    grant["source_digest"] =
        f.chrome("evxInspect", json!({})).await.unwrap()["source_digest"].clone();
    // Verification in the open prompt leaves the reviewed inputs unchanged.
    f.chrome("evxCheckBuild", check(&wasm, &input))
        .await
        .unwrap();
    assert_eq!(
        f.chrome("evxInspect", json!({})).await.unwrap()["source_digest"],
        grant["source_digest"]
    );
    f.chrome("evxSetSourcePolicy", json!({"required":false}))
        .await
        .unwrap();
    f.refused("evxGrant", grant, "inspect again").await;
    assert_eq!(source(&f).await["status"], "verified");
}

#[tokio::test]
async fn source_requirement_blocks_manual_and_scheduled_runs_until_an_exact_rebuild() {
    let f = Fixture::without_scheduler(Options::with_job(86400)).await;
    let wasm = wat::parse_str(SIMPLE).unwrap();
    publish(&f, SOURCE, &wasm, 1);
    f.chrome("evxGrant", f.enable_params().await).await.unwrap();
    f.chrome("evxSetSourcePolicy", json!({"required":true}))
        .await
        .unwrap();
    assert_eq!(f.job(JOB).await["paused_reason"], "source_required");
    assert!(f.chrome("evxRunJob", json!({"job":JOB})).await.is_err());
    if f.service.execution().is_ok() {
        f.refused("evxRunOnce", json!({"program":PROGRAM}), "Verified source")
            .await;
    }
    let input = source(&f).await;
    let shown = f.chrome("evxInspect", json!({})).await.unwrap();
    f.chrome("evxCheckBuild", check(&wasm, &input))
        .await
        .unwrap();
    assert!(f.job(JOB).await["paused_reason"].is_null());
    if f.service.execution().is_ok() {
        let run = f
            .chrome(
                "evxRunOnce",
                json!({"program":PROGRAM,"source_digest":shown["source_digest"]}),
            )
            .await
            .unwrap();
        assert_eq!(run["value"], 42, "{run}");
    }
    let changed = wat::parse_str(SIMPLE.replace("42", "43")).unwrap();
    publish(&f, SOURCE, &changed, 2);
    let new_input = source(&f).await;
    assert_eq!(f.job(JOB).await["paused_reason"], "source_required");
    assert_eq!(
        f.chrome("evxCheckBuild", check(&wasm, &new_input))
            .await
            .unwrap()["status"],
        "mismatch"
    );
    if f.service.execution().is_ok() {
        f.refused("evxRunOnce", json!({"program":PROGRAM}), "Verified source")
            .await;
    }
    f.chrome("evxSetSourcePolicy", json!({"required":false}))
        .await
        .unwrap();
    assert!(f.job(JOB).await["paused_reason"].is_null());
    if f.service.execution().is_ok() {
        f.refused(
            "evxRunOnce",
            json!({"program":PROGRAM,"source_digest":shown["source_digest"]}),
            "inspect again",
        )
        .await;
    }
}
