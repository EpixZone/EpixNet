use super::*;
use evx_api::HostCancellation;
use std::cell::Cell;

fn compile(body: &str) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
            (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) "{{\"op\":\"trackers.refresh\"}}")
            (func (export "run") (result i32) {body}))"#
    ))
    .unwrap()
}

const ASK: &str = "i32.const 0 i32.const 25 i32.const 64 i32.const 4096 call $call";
const SPIN: &str = "(loop br 0) i32.const 42";

fn guest(body: &str) -> Prepared {
    prepare(&compile(body), &Limits::default()).unwrap()
}

fn unused(_: Request) -> Result<Response, Denied> {
    panic!("unexpected broker call")
}

fn queue(request: Request) -> Result<Response, Denied> {
    assert_eq!(request, Request::TrackersRefresh);
    Ok(Response::Queued {
        ok: true,
        queued: true,
    })
}

#[test]
fn binary_and_abi_validation_precede_admission() {
    for bytes in [
        b"(module)".to_vec(),
        vec![0; MAX_BINARY + 1],
        wat::parse_str(
            r#"(module (import "wasi_snapshot_preview1" "path_open" (func))
            (memory (export "memory") 1) (func (export "run") (result i32) i32.const 0))"#,
        )
        .unwrap(),
        wat::parse_str(
            r#"(module (func $start) (start $start)
            (memory (export "memory") 1) (func (export "run") (result i32) i32.const 0))"#,
        )
        .unwrap(),
        wat::parse_str(
            r#"(module (memory (export "memory") 17)
            (func (export "run") (result i32) i32.const 0))"#,
        )
        .unwrap(),
        compile(&format!("{} i32.const 0", "nop ".repeat(8192))),
    ] {
        assert!(prepare(&bytes, &Limits::default()).is_err());
    }
    let bad = Limits {
        wall_seconds: f64::NAN,
        ..Limits::default()
    };
    assert!(prepare(&compile("i32.const 0"), &bad).is_err());
}

#[test]
fn scores_and_bounded_memory_growth() {
    let result = guest("i32.const 19 i32.const 23 i32.add").run(|| false, unused);
    assert_eq!(result.status, Status::Ok, "{result:?}");
    assert_eq!(result.value, Some(42));
    assert!(result.fuel_used > 0);
    assert_eq!(result.memory_bytes, 65536);
    let result = guest("i32.const 16 memory.grow").run(|| false, unused);
    assert_eq!(result.value, Some(-1));
    assert_eq!(result.memory_bytes, 65536);
    let large = Limits {
        memory_bytes: 64 << 20,
        fuel: u64::from(u32::MAX),
        host_calls: 1024,
        ..Limits::default()
    };
    let result = prepare(&compile("i32.const 64 memory.grow"), &large)
        .unwrap()
        .run(|| false, unused);
    assert_eq!(result.value, Some(-1));
    let cap = result.effective_limits.unwrap();
    assert_eq!(
        (cap.memory_bytes, cap.fuel, cap.host_calls),
        (MAX_MEMORY, MAX_FUEL, MAX_CALLS)
    );
}

#[test]
fn cooperatively_interrupts_a_tight_loop_and_enforces_total_fuel() {
    let result = guest(SPIN).run(|| false, unused);
    assert_eq!(result.status, Status::Error);
    assert_eq!(result.error.as_deref(), Some("fuel exhausted"));
    assert!(result.fuel_used <= Limits::default().fuel && result.fuel_used > SLICE);

    let polls = Cell::new(0);
    let result = guest(SPIN).run(
        || {
            polls.set(polls.get() + 1);
            polls.get() == 2
        },
        unused,
    );
    assert_eq!(
        result.host_cancellation,
        Some(HostCancellation::AuthorityChanged)
    );
    assert!(result.fuel_used > 0 && result.fuel_used < Limits::default().fuel);

    let mut expired = guest(ASK);
    expired.deadline = Instant::now();
    let result = expired.run(|| false, unused);
    assert_eq!(result.status, Status::Timeout);
    assert!(!result.worker_started);
}

#[test]
fn queues_only_authorized_refresh_after_a_clean_return() {
    let result = guest(ASK).run(|| false, queue);
    assert_eq!(result.status, Status::Ok, "{result:?}");
    assert!(result.tracker_refresh_requested);
    assert_eq!(result.broker_calls, 1);
    assert_eq!(result.value, Some(25));
    assert!(!serde_json::to_value(&result)
        .unwrap()
        .as_object()
        .unwrap()
        .contains_key("tracker_refresh_requested"));

    let denied = guest(ASK).run(|| false, |_| Ok(Response::error("denied")));
    assert!(!denied.tracker_refresh_requested);
    let trap = guest(&format!("{ASK} drop unreachable")).run(|| false, queue);
    assert_eq!(trap.status, Status::Error);
    assert!(!trap.tracker_refresh_requested);

    let stop = Cell::new(false);
    let interrupted = guest(ASK).run(
        || stop.get(),
        |request| {
            stop.set(true);
            queue(request)
        },
    );
    assert_eq!(
        interrupted.host_cancellation,
        Some(HostCancellation::AuthorityChanged)
    );
    assert!(!interrupted.tracker_refresh_requested);
}

#[test]
fn validates_pointers_and_requests_before_exposing_them_to_the_broker() {
    for args in [
        "-1 25 64 4096",
        "0 25 64 4095",
        "0 25 2147483647 4096",
        "0 8193 64 4096",
    ] {
        let body = args
            .split(' ')
            .map(|n| format!("i32.const {n} "))
            .collect::<String>();
        let result = guest(&format!("{body}call $call")).run(|| false, unused);
        assert_eq!(result.value, Some(-1));
        assert!(result.responses.is_empty());
    }
    let malformed = guest(&ASK.replace("const 25", "const 24")).run(|| false, unused);
    assert!(!malformed.responses[0].is_ok());
    assert!(!malformed.tracker_refresh_requested);
    let overlap = guest(&format!(
        "{} drop i32.const 3 i32.load8_u",
        ASK.replace("const 64", "const 0")
    ))
    .run(|| false, queue);
    assert_eq!(overlap.value, Some(i32::from(b'k')));
    let limits = Limits {
        host_calls: 1,
        ..Limits::default()
    };
    let twice = prepare(&compile(&format!("{ASK} drop {ASK}")), &limits)
        .unwrap()
        .run(|| false, queue);
    assert_eq!(twice.status, Status::Error);
    assert_eq!(twice.broker_calls, 1);
    assert!(!twice.tracker_refresh_requested);
}

#[test]
fn enforces_stack_depth_and_charges_large_translations() {
    let recursive = guest("call 1").run(|| false, unused);
    assert_eq!(recursive.status, Status::Error);
    assert_eq!(recursive.error.as_deref(), Some("guest stack limit"));
    assert!(recursive.fuel_used < SLICE);
    let body = format!("{} i32.const 42", "nop ".repeat(4000));
    let translated = guest(&body).run(|| false, unused);
    assert_eq!(translated.value, Some(42), "{translated:?}");
    assert!(translated.fuel_used >= 4000 * 7);
    let limits = Limits {
        fuel: 20_000,
        ..Limits::default()
    };
    let too_little = prepare(&compile(&body), &limits)
        .unwrap()
        .run(|| false, unused);
    assert_eq!(too_little.error.as_deref(), Some("fuel exhausted"));
}

fn terminal_module(calls: usize) -> Vec<u8> {
    let request = r#"{"op":"terminal.io","output":"","wait_ms":100}"#;
    let call = format!(
        "i32.const 0 i32.const {} i32.const 128 i32.const 4096 call $call drop ",
        request.len()
    );
    wat::parse_str(format!(
        r#"(module
            (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) {request:?})
            (func (export "run") (result i32) {} i32.const 0))"#,
        call.repeat(calls)
    ))
    .unwrap()
}

#[test]
fn terminal_profile_admits_large_entry_and_ram_only_within_its_own_ceiling() {
    let large = Limits {
        memory_bytes: 128 << 20,
        fuel: 1_000_000_000_000,
        host_calls: 16_384,
        wall_seconds: 600.0,
        process_cpu_seconds: 120.0,
        process_rss_bytes: 1 << 30,
        host_call_seconds: 15.0,
        storage_bytes: 4096,
    };
    // The Linux guest uses a >10 KiB function and grows memory by 32 MiB.
    let body = compile(&format!(
        "{} i32.const 512 memory.grow",
        "nop ".repeat(10_654)
    ));
    assert!(prepare(&body, &large).is_err());
    let result = prepare_terminal(&body, &large)
        .unwrap()
        .run(|| false, unused);
    assert_eq!(result.value, Some(1), "{result:?}");
    assert_eq!(result.memory_bytes, 513 * 65_536);
    assert_eq!(
        result.effective_limits,
        Some(Limits {
            storage_bytes: large.storage_bytes,
            ..TERMINAL_CEILING
        })
    );
    assert!(result.fuel_used > SLICE);
    let over = prepare_terminal(&compile("i32.const 1024 memory.grow"), &large)
        .unwrap()
        .run(|| false, unused);
    assert_eq!(over.value, Some(-1));
    let oversized = compile(&format!("{} i32.const 0", "nop ".repeat(16_384)));
    assert!(prepare_terminal(&oversized, &large).is_err());
    assert!(prepare_terminal(b"(module)", &large).is_err());
}

#[test]
fn terminal_charges_each_call_without_retaining_input_or_allowing_job_effects() {
    let limits = Limits {
        host_calls: 65,
        ..TERMINAL_CEILING
    };
    let terminal = prepare_terminal(&terminal_module(66), &limits).unwrap();
    let result = terminal.run(
        || false,
        |request| {
            assert!(matches!(request, Request::TerminalIo { .. }));
            Ok(Response::Terminal {
                ok: true,
                input: "4142".into(),
            })
        },
    );
    assert_eq!(result.error.as_deref(), Some("host call budget exhausted"));
    assert_eq!(result.broker_calls, 65);
    assert!(result.responses.is_empty());
    let job = prepare_terminal(&compile(ASK), &limits)
        .unwrap()
        .run(|| false, unused);
    assert_eq!(job.broker_calls, 1);
    assert!(!job.tracker_refresh_requested);
}

#[test]
fn terminal_idle_waits_consume_wall_and_call_time_but_not_guest_cpu() {
    let mut limits = Limits {
        process_cpu_seconds: 0.05,
        ..TERMINAL_CEILING
    };
    let request = terminal_module(1);
    let run = |limits: &Limits| {
        prepare_terminal(&request, limits).unwrap().run(
            || false,
            |_| {
                std::thread::sleep(Duration::from_millis(120));
                Ok(Response::Terminal {
                    ok: true,
                    input: String::new(),
                })
            },
        )
    };
    assert_eq!(run(&limits).status, Status::Ok);
    limits.host_call_seconds = 0.05;
    assert_eq!(run(&limits).status, Status::Timeout);
    limits.host_call_seconds = 0.1;
    limits.wall_seconds = 0.1;
    assert_eq!(run(&limits).status, Status::Timeout);
}

#[test]
fn terminal_revocation_interrupts_compute_and_pending_input() {
    let polls = Cell::new(0);
    let compute = prepare_terminal(&compile(SPIN), &TERMINAL_CEILING)
        .unwrap()
        .run(
            || {
                polls.set(polls.get() + 1);
                polls.get() >= 2
            },
            unused,
        );
    assert_eq!(
        compute.host_cancellation,
        Some(HostCancellation::AuthorityChanged)
    );
    assert!(compute.fuel_used > 0 && compute.fuel_used <= 2 * SLICE);
    let stopped = Cell::new(false);
    let input = prepare_terminal(&terminal_module(2), &TERMINAL_CEILING)
        .unwrap()
        .run(
            || stopped.get(),
            |_| {
                stopped.set(true);
                Ok(Response::Terminal {
                    ok: true,
                    input: String::new(),
                })
            },
        );
    assert_eq!(
        input.host_cancellation,
        Some(HostCancellation::AuthorityChanged)
    );
    assert_eq!(input.broker_calls, 1);
}

// Execute a metered loop between reads. Wasmi can precharge consecutive
// calls in a straight-line block, leaving no fuel delta between them.
fn metered_terminal(output: &str, wait: u32) -> Vec<u8> {
    let request = format!(r#"{{"op":"terminal.io","output":"{output}","wait_ms":{wait}}}"#);
    let call = format!(
        "i32.const 0 i32.const {} i32.const 128 i32.const 4096 call $call drop",
        request.len()
    );
    wat::parse_str(format!(
        r#"(module
                (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 0) {request:?})
                (func (export "run") (result i32) (local $n i32)
                    {call}
                    (loop $work
                        local.get $n i32.const 1 i32.add local.tee $n
                        i32.const 5000 i32.lt_u br_if $work)
                    {call} i32.const 42))"#,
    ))
    .unwrap()
}

#[test]
fn only_empty_blocking_reads_defer_a_terminal_resume() {
    let limits = Limits {
        fuel: 100_000,
        ..TERMINAL_CEILING
    };
    for (output, wait, input, expected) in [
        ("", 100, "", 1),
        ("41", 100, "", 0),
        ("", 0, "", 0),
        ("", 100, "41", 0),
    ] {
        let mut pauses = 0;
        let result = prepare_terminal(&metered_terminal(output, wait), &limits)
            .unwrap()
            .run_with_idle(
                || false,
                |_| {
                    Ok(Response::Terminal {
                        ok: true,
                        input: input.into(),
                    })
                },
                |delay| {
                    assert!(!delay.is_zero());
                    pauses += 1;
                },
            );
        assert_eq!(pauses, expected);
        assert_eq!(result.value, Some(42));
        assert_eq!(result.broker_calls, 2);
        assert!(result.fuel_used > 5000 && result.fuel_used <= limits.fuel);
    }
}

#[test]
fn mobile_deadline_includes_time_before_the_interpreter_started() {
    let deadline = Instant::now();
    let result = prepare_terminal(&terminal_module(1), &TERMINAL_CEILING)
        .unwrap()
        .with_deadline(deadline)
        .run(|| false, unused);
    assert_eq!(result.status, Status::Timeout);
    assert_eq!(result.error.as_deref(), Some("Session time limit reached."));
    assert!(!result.worker_started);
}

#[test]
fn scheduling_honors_cancellation_and_preserves_fuel_and_call_accounting() {
    let limits = Limits {
        fuel: 100_000,
        ..TERMINAL_CEILING
    };
    let module = metered_terminal("", 100);
    let poll = |_| {
        Ok(Response::Terminal {
            ok: true,
            input: String::new(),
        })
    };
    let guest = || prepare_terminal(&module, &limits).unwrap();
    let baseline = guest().run(|| false, poll);
    let interrupted = Cell::new(false);
    let result = guest().run_with_idle(|| interrupted.get(), poll, |_| interrupted.set(true));
    assert_eq!(
        result.host_cancellation,
        Some(HostCancellation::AuthorityChanged)
    );
    assert_eq!(result.broker_calls, 2);
    let remaining = Duration::from_millis(500);
    let mut pauses = 0;
    let paced = guest()
        .with_deadline(Instant::now() + remaining)
        .run_with_idle(
            || false,
            poll,
            |delay| {
                assert!(delay <= remaining);
                pauses += 1;
            },
        );
    assert_eq!(pauses, 1);
    assert_eq!(paced.status, Status::Ok);
    assert_eq!(paced.fuel_used, baseline.fuel_used);
    assert_eq!(paced.broker_calls, baseline.broker_calls);
}
