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
