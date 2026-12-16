#![cfg(any(target_os = "linux", target_os = "macos"))]
//! The worker checks the engine identity the host names for an artifact.
//!
//! The host compares the compiler's engine key with its own before it starts
//! a run, but the host and the worker are separate binaries. If the worker
//! binary is replaced between the compile and the run of one activation, only
//! the worker can see that the artifact was built for another engine, and it
//! must refuse before it deserializes anything.
//!
//! This drives the real confined worker. The Windows worker cannot be started
//! directly (it requires the host's job and token), so Windows relies on the
//! same `run_confined` code and on the runtime's own unit test.

use std::io::Write;
use std::process::{Command, Stdio};

use evx_api::frames::{
    decode_compiler_reply, encode, encode_worker_init, FromCompiler, FromWorker, ToCompiler,
    ToWorker, WorkerResult, WorkerStatus,
};
use evx_api::{strict, Limits};

const SOURCE: &str =
    r#"(module (memory (export "memory") 1) (func (export "run") (result i32) i32.const 42))"#;

/// SHA-256 of the bytes `not an artifact`.
const NOT_AN_ARTIFACT_SHA256: &str =
    "129fd86008ceca429954dd37d4e94e9839eec679778b4b90593883161e4b5668";

#[cfg(target_os = "linux")]
fn landlock_abi() -> libc::c_long {
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0,
            1,
        )
    }
}

/// Run one worker mode on one input frame and return the body of its reply.
fn worker(mode: &str, input: &[u8]) -> Vec<u8> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_evx-worker"))
        .arg(mode)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A worker that refuses before it reads closes the pipe. Let the exit
    // status below report that, with the worker's own message.
    let _ = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{mode}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.len() >= 4, "{mode}: no reply frame");
    let length = u32::from_be_bytes(output.stdout[..4].try_into().unwrap()) as usize;
    assert_eq!(output.stdout.len(), length + 4, "one reply frame");
    output.stdout[4..].to_vec()
}

fn run(artifact: &[u8], artifact_sha256: &str, engine_key: &str) -> WorkerResult {
    let init = encode_worker_init(&ToWorker::Init {
        artifact: artifact.to_vec(),
        artifact_sha256: artifact_sha256.into(),
        engine_key: engine_key.into(),
        limits: Limits::default(),
        unlimited_runtime: false,
    })
    .unwrap();
    match strict::parse_typed::<FromWorker>(&worker("run", &init)).unwrap() {
        FromWorker::Result(result) => result,
        other => panic!("expected a result, got {other:?}"),
    }
}

#[test]
fn worker_refuses_an_artifact_the_host_names_for_another_engine() {
    #[cfg(target_os = "linux")]
    if landlock_abi() < 3 {
        // As in linux_confinement.rs: native CI sets this variable so that a
        // missing security module fails instead of passing as a skip.
        assert!(
            std::env::var_os("EVX_REQUIRE_LINUX_CONFINEMENT").is_none(),
            "Landlock unavailable on required conformance host"
        );
        return;
    }
    let compile = encode(&ToCompiler::CompileText {
        source: SOURCE.as_bytes().to_vec(),
    })
    .unwrap();
    let (artifact, sha256, engine_key) =
        match decode_compiler_reply(&worker("compile", &compile)).unwrap() {
            FromCompiler::Artifact {
                artifact,
                artifact_sha256,
                engine_key,
            } => (artifact, artifact_sha256, engine_key),
            FromCompiler::Rejected { error } => panic!("fixture rejected: {error}"),
        };

    // The key the compiler reported is this worker's own: the run goes ahead.
    let accepted = run(&artifact, &sha256, &engine_key);
    assert_eq!(accepted.status, WorkerStatus::Ok, "{accepted:?}");
    assert_eq!(accepted.value, Some(42));
    assert!(accepted.fuel_used > 0, "{accepted:?}");

    // The same bytes under another engine's key: refused, nothing is run.
    let other = engine_key.replacen("wasmtime-", "wasmtime-0.", 1);
    assert_ne!(other, engine_key);
    let refused = run(&artifact, &sha256, &other);
    assert_eq!(refused.status, WorkerStatus::Error, "{refused:?}");
    assert_eq!(refused.value, None);
    assert_eq!(refused.error.as_deref(), Some("artifact engine mismatch"));
    assert_eq!(refused.fuel_used, 0);

    // The refusal comes before the deserializer. These bytes are no artifact
    // and their digest is right, so a check placed after `Module::deserialize`
    // would report "artifact rejected" here.
    let garbage = run(b"not an artifact", NOT_AN_ARTIFACT_SHA256, &other);
    assert_eq!(garbage.status, WorkerStatus::Error, "{garbage:?}");
    assert_eq!(garbage.error.as_deref(), Some("artifact engine mismatch"));
}
