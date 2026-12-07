#![cfg(target_os = "linux")]
//! Every guest file broker call starts one helper. A
//! finished helper must not keep a supervisor descriptor open for the rest of
//! the run, and guest-driven descriptor growth must not be able to reach the
//! process-wide child admission latch and the reboot-only lifecycle barrier.
//!
//! One test function: the admission latch and RLIMIT_NOFILE are process wide.
mod common;
use common::*;
use evx_api::{Capability, Limits, Status};
use evx_supervisor::direct_lifecycle::DirectLifecycle;
use evx_supervisor::{run_guest, RunOptions};
use std::sync::{Arc, Mutex};

const CALLS: u32 = 100;

/// `count` reads of a missing workspace path: no file has to exist.
fn missing_reads_wat(count: u32) -> String {
    let payload = br#"{"op":"workspace.read","path":"missing"}"#;
    let bytes: String = payload.iter().map(|b| format!("\\{b:02x}")).collect();
    format!(
        r#"(module
  (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{bytes}")
  (func (export "run") (result i32) (local $remaining i32) (local $result i32)
    i32.const {count} local.set $remaining
    (loop $again
      i32.const 0 i32.const {} i32.const 4096 i32.const 4096 call $call local.set $result
      local.get $remaining i32.const 1 i32.sub local.tee $remaining br_if $again)
    local.get $result))"#,
        payload.len()
    )
}

fn open_descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

fn generous() -> Limits {
    Limits {
        host_calls: CALLS + 20,
        wall_seconds: 30.0,
        host_call_seconds: 5.0,
        process_cpu_seconds: 30.0,
        ..Limits::default()
    }
}

fn nofile() -> libc::rlimit {
    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) },
        0
    );
    current
}

fn set_nofile(limit: &libc::rlimit) {
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, limit) }, 0);
}

#[test]
fn finished_helpers_release_descriptors_and_cannot_latch_admission() {
    if evx_supervisor::confinement_available().is_err() {
        return;
    }
    let wat = missing_reads_wat(CALLS);

    // Part A: descriptors the supervisor holds while helper N runs.
    let f = Fixture::new();
    f.set_capabilities(&[Capability::WorkspaceRead]);
    f.broker.set_limits(generous()).unwrap();
    let samples = Arc::new(Mutex::new(Vec::new()));
    let retained = f.run_with(
        &wat,
        RunOptions {
            after_helper_spawn: Some(Box::new({
                let samples = samples.clone();
                move |call, _, _| samples.lock().unwrap().push((call, open_descriptors()))
            })),
            ..Default::default()
        },
    );
    assert_eq!(retained.status, Status::Ok, "{retained:?}");
    assert_eq!(retained.broker_calls, CALLS, "{retained:?}");
    let samples = samples.lock().unwrap().clone();
    let (first, last) = (samples[0], samples[samples.len() - 1]);
    let growth = last.1.saturating_sub(first.1);
    eprintln!(
        "part A: open descriptors at helper spawn {} -> {} over {} helpers (growth {growth})",
        first.1,
        last.1,
        samples.len()
    );
    drop(f);

    // Part B: the same guest under a journaled direct lifecycle with limited
    // descriptor headroom, as on a busy node or a 256-descriptor default.
    let mut fixture = Fixture::new();
    fixture.set_capabilities(&[Capability::WorkspaceRead]);
    fixture.broker.set_limits(generous()).unwrap();
    let control = tempfile::tempdir().unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(control.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = control.path().join("lifecycle");
    let journal = DirectLifecycle::provision_fresh(&path).unwrap();
    fixture.config.direct_lifecycle = Some(journal.scope("game-a").unwrap());
    let artifact = compile_ok(&fixture.config, &wat);
    let original = nofile();
    let headroom = (open_descriptors() + 40) as libc::rlim_t;
    set_nofile(&libc::rlimit {
        rlim_cur: headroom.min(original.rlim_max),
        rlim_max: original.rlim_max,
    });
    let pressured = run_guest(
        &fixture.config,
        &artifact,
        &fixture.broker,
        RunOptions::default(),
    );
    set_nofile(&original);
    let admission = evx_supervisor::process::child_admission_status();
    fixture.config.direct_lifecycle = None;
    drop(journal);
    let reopened = DirectLifecycle::open(&path).map(|_| ());
    eprintln!(
        "part B (soft limit {headroom}): status {:?} broker_calls {} error {:?}; admission after run: {:?}; DirectLifecycle::open: {:?}",
        pressured.status, pressured.broker_calls, pressured.error, admission, reopened
    );

    assert!(
        growth <= 4,
        "each finished helper pins a supervisor descriptor: {samples:?}"
    );
    assert_eq!(pressured.status, Status::Ok, "{pressured:?}");
    assert_eq!(pressured.broker_calls, CALLS, "{pressured:?}");
    assert!(admission.is_ok(), "child admission latched: {admission:?}");
    assert!(
        reopened.is_ok(),
        "lifecycle requires an OS reboot: {reopened:?}"
    );
}
