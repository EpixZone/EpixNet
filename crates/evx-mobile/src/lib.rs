//! One-shot, binary-only EVX interpreter for the mobile profile.
//!
//! Preparation validates and instantiates a fresh module without running any
//! guest code. The host persists admission before consuming [`Prepared`].
//! Only `evx.call` can suspend for a typed broker operation. The host owns
//! consent, effect publication and durable state. Its callbacks must be bounded
//! by the call deadline. No guest callbacks, timers or engine state survive a run.
//!
//! These are guest resource limits. They cannot contain a native engine failure
//! or measure per-process RSS or CPU time.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use evx_api::{Denied, Limits, Request, Response, RunResult, Status, MAX_REQUEST, MAX_RESPONSE};
use evx_validation::validate::{
    validate_with, Caps, EXPORT_MEMORY, EXPORT_RUN, IMPORT_MODULE, IMPORT_NAME,
};
use wasmi::{
    Caller, CompilationMode, Config, EnforcedLimits, Engine, Linker, Memory, Module, Store,
    StoreLimits, StoreLimitsBuilder, TypedFunc, TypedResumableCall, Val,
};

mod idle;

/// Largest accepted core Wasm binary.
pub const MAX_BINARY: usize = 65_536;
/// Per-invocation guest memory cap in bytes.
pub const MAX_MEMORY: u64 = 4 * 1024 * 1024;
/// Includes the cost of translating guest functions on first use.
pub const MAX_FUEL: u64 = 10_000_000;
/// Maximum calls, including malformed requests.
pub const MAX_CALLS: u32 = 64;
/// Foreground-only guest budget. RSS is a policy estimate because Wasmi
/// executes in the shared app process.
pub const TERMINAL_CEILING: Limits = Limits {
    memory_bytes: 64 * 1024 * 1024,
    fuel: 300_000_000_000,
    host_calls: 16_384,
    storage_bytes: 4 * 1024 * 1024,
    wall_seconds: 300.0,
    host_call_seconds: 5.0,
    process_cpu_seconds: 60.0,
    process_rss_bytes: 512 * 1024 * 1024,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Ordinary,
    Terminal,
}

// Bound between cancellation checks for a tight guest loop. The first
// slice must cover lazy translation of the largest entry function at seven
// fuel per byte. Terminals get twice the initial slice for a 16 KiB body.
const SLICE: u64 = 65_536;

struct State {
    bounds: StoreLimits,
    call: Option<[i32; 4]>,
}

/// A private instance with a checked entry point, consumed by [`Prepared::run`].
pub struct Prepared {
    store: Store<State>,
    memory: Memory,
    entry: TypedFunc<(), i32>,
    limits: Limits,
    started: Instant,
    deadline: Instant,
    profile: Profile,
}

fn suspend(
    mut caller: Caller<'_, State>,
    rp: i32,
    rl: i32,
    op: i32,
    oc: i32,
) -> Result<i32, wasmi::Error> {
    // Return a resumable host trap. No native work or authorization happens
    // in the interpreter. No guest-provided pointer reaches the broker.
    caller.data_mut().call = Some([rp, rl, op, oc]);
    Err(wasmi::Error::new("evx.call"))
}

/// Verify the EVX ABI and instantiate a fresh interpreter. This never accepts
/// text, native code or a serialized engine artifact.
pub fn prepare(module: &[u8], limits: &Limits) -> Result<Prepared, Denied> {
    prepare_for(module, limits, Profile::Ordinary)
}

/// Prepare a separately approved foreground terminal. The host must revoke
/// execution on loss of foreground authority and bound every broker wait.
pub fn prepare_terminal(module: &[u8], limits: &Limits) -> Result<Prepared, Denied> {
    prepare_for(module, limits, Profile::Terminal)
}

fn prepare_for(module: &[u8], limits: &Limits, profile: Profile) -> Result<Prepared, Denied> {
    let started = Instant::now();
    limits.validate()?;
    if module.len() > MAX_BINARY {
        return Err(Denied::new("mobile Wasm binary limit"));
    }
    let (limits, wall, body_bytes) = match profile {
        Profile::Ordinary => {
            let mut limits = limits.clone();
            limits.memory_bytes = limits.memory_bytes.min(MAX_MEMORY);
            limits.fuel = limits.fuel.min(MAX_FUEL);
            limits.host_calls = limits.host_calls.min(MAX_CALLS);
            limits.wall_seconds = limits.wall_seconds.min(30.0);
            limits.host_call_seconds = limits.host_call_seconds.min(limits.wall_seconds);
            let wall = limits.wall_seconds.min(limits.process_cpu_seconds);
            (limits, wall, 8192)
        }
        Profile::Terminal => {
            let limits = limits.restricted_to(&TERMINAL_CEILING);
            let wall = limits.wall_seconds;
            (limits, wall, 16_384)
        }
    };
    let deadline = started + Duration::from_secs_f64(wall);
    let caps = Caps {
        max_functions: 512,
        max_params: 32,
        max_locals_per_function: 256,
        max_total_locals: 4096,
        max_body_bytes: body_bytes,
        max_weighted_complexity: 100_000,
        max_table_elements: 256,
        max_data_segments: 128,
        max_globals: 256,
        max_exports: 64,
        ..Caps::default()
    };
    let summary =
        validate_with(module, &caps).map_err(|_| Denied::new("invalid mobile EVX module"))?;
    if summary.memory_min_pages > limits.memory_bytes / 65_536 {
        return Err(Denied::new("initial guest memory limit"));
    }

    let mut config = Config::default();
    config
        .allow_start_fn(false)
        .wasm_multi_memory(false)
        .wasm_reference_types(false)
        .wasm_tail_call(false)
        .wasm_extended_const(false)
        .ignore_custom_sections(true)
        .consume_fuel(true)
        .compilation_mode(CompilationMode::LazyTranslation)
        .enforced_limits(EnforcedLimits::strict())
        .set_max_recursion_depth(128)
        .set_max_stack_height(256 * 1024)
        .set_max_cached_stacks(0);
    let engine = Engine::new(&config);
    let module =
        Module::new(&engine, module).map_err(|_| Denied::new("mobile Wasm validation failed"))?;
    let bounds = StoreLimitsBuilder::new()
        .instances(1)
        .memories(1)
        .tables(1)
        .table_elements(caps.max_table_elements as usize)
        .memory_size(limits.memory_bytes as usize)
        .build();
    let mut store = Store::new(&engine, State { bounds, call: None });
    store.limiter(|state| &mut state.bounds);
    let mut linker = Linker::new(&engine);
    linker
        .func_wrap(IMPORT_MODULE, IMPORT_NAME, suspend)
        .map_err(|_| Denied::new("mobile Wasm import failed"))?;
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .map_err(|_| Denied::new("mobile Wasm instantiation failed"))?;
    let entry = instance
        .get_typed_func::<(), i32>(&store, EXPORT_RUN)
        .map_err(|_| Denied::new("mobile Wasm entry point missing"))?;
    let memory = instance
        .get_memory(&store, EXPORT_MEMORY)
        .ok_or_else(|| Denied::new("mobile Wasm memory missing"))?;
    if Instant::now() >= deadline {
        return Err(Denied::new("mobile preparation deadline"));
    }
    Ok(Prepared {
        store,
        memory,
        entry,
        limits,
        started,
        deadline,
        profile,
    })
}

enum Stop {
    Timeout(&'static str),
    Denied(Denied),
    Fault(&'static str),
}

impl From<wasmi::Error> for Stop {
    fn from(error: wasmi::Error) -> Self {
        match error.as_trap_code() {
            Some(wasmi::TrapCode::OutOfFuel) => Self::Fault("fuel exhausted"),
            Some(wasmi::TrapCode::StackOverflow) => Self::Fault("guest stack limit"),
            _ => Self::Fault("mobile Wasm trap"),
        }
    }
}

impl Prepared {
    /// Bound execution by a host deadline that may have started before
    /// verification or preparation. Never extend the signed wall limit.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = self.deadline.min(deadline);
        self
    }

    fn check(&self, host_time: Duration, cancelled: &impl Fn() -> bool) -> Result<(), Stop> {
        let now = Instant::now();
        if now >= self.deadline {
            let message = match self.profile {
                Profile::Terminal => "Session time limit reached.",
                Profile::Ordinary => "mobile execution deadline",
            };
            return Err(Stop::Timeout(message));
        }
        if cancelled() {
            return Err(Stop::Denied(Denied::Cancelled(
                "mobile execution cancelled".into(),
            )));
        }
        // Guest work remains bounded even while waiting for user input
        // or scheduling a later resume consumes only wall time.
        let active = now.duration_since(self.started).saturating_sub(host_time);
        if self.profile == Profile::Terminal
            && active.as_secs_f64() >= self.limits.process_cpu_seconds
        {
            return Err(Stop::Timeout("mobile active execution limit reached"));
        }
        Ok(())
    }

    /// Execute once. Check cancellation around every broker request, before
    /// every fuel refill and on completion. The host must still recheck
    /// authority before any network I/O or other external effect.
    pub fn run(
        self,
        cancelled: impl Fn() -> bool,
        broker: impl FnMut(Request) -> Result<Response, Denied>,
    ) -> RunResult {
        self.run_with_idle(cancelled, broker, |_| {})
    }

    /// Allow a foreground host to defer resuming an idle terminal. The
    /// callback must return on input, revocation, shutdown or after the
    /// supplied duration, whichever comes first. It runs outside evx.call.
    /// Idle time counts against the wall clock. All guest work stays metered.
    pub fn run_with_idle(
        mut self,
        cancelled: impl Fn() -> bool,
        mut broker: impl FnMut(Request) -> Result<Response, Denied>,
        mut idle: impl FnMut(Duration),
    ) -> RunResult {
        let mut pacer = idle::Pacer::default();
        let mut report = RunResult::denied("execution cancelled");
        let mut unissued = self.limits.fuel;
        let terminal = self.profile == Profile::Terminal;
        let mut host_time = Duration::ZERO;
        let mut queued = false;
        let outcome = (|| {
            self.check(host_time, &cancelled)?;
            // A terminal may have a 16 KiB entry function. Charge its lazy
            // translation before resuming at the usual cancellation cadence.
            let initial = unissued.min(if terminal { 2 * SLICE } else { SLICE });
            self.store.set_fuel(initial)?;
            unissued -= initial;
            report.worker_started = true;
            let mut step = self.entry.call_resumable(&mut self.store, ())?;
            loop {
                self.check(host_time, &cancelled)?;
                step = match step {
                    TypedResumableCall::Finished(value) => return Ok(value),
                    TypedResumableCall::OutOfFuel(paused) => {
                        let remaining = self.store.get_fuel()?;
                        let needed = paused.required_fuel().saturating_sub(remaining);
                        if unissued == 0 || needed > unissued {
                            return Err(Stop::Fault("fuel exhausted"));
                        }
                        let refill = unissued.min(SLICE.max(needed));
                        self.store.set_fuel(remaining + refill)?;
                        unissued -= refill;
                        paused.resume(&mut self.store)?
                    }
                    TypedResumableCall::HostTrap(paused) => {
                        if report.broker_calls >= self.limits.host_calls {
                            return Err(Stop::Fault("host call budget exhausted"));
                        }
                        report.broker_calls += 1;
                        let start = Instant::now();
                        let mut empty_poll = false;
                        let mut timed_broker = |request| {
                            let waiting = matches!(&request, Request::TerminalIo { output, wait_ms }
                                if output.is_empty() && *wait_ms > 0);
                            let before = Instant::now();
                            let result = broker(request);
                            host_time += before.elapsed();
                            empty_poll = waiting
                                && matches!(&result, Ok(Response::Terminal { ok: true, input }) if input.is_empty());
                            result
                        };
                        let len = dispatch(
                            &mut self.store,
                            self.memory,
                            &mut timed_broker,
                            &mut report,
                            &mut queued,
                            self.profile,
                        );
                        self.check(host_time, &cancelled)?;
                        let len = len?;
                        if start.elapsed().as_secs_f64() >= self.limits.host_call_seconds {
                            return Err(Stop::Timeout("mobile host call deadline"));
                        }
                        if terminal && empty_poll {
                            let elapsed = self.started.elapsed();
                            let used = self.limits.fuel - unissued - self.store.get_fuel()?;
                            host_time += pacer.pause(
                                &self.limits,
                                elapsed,
                                elapsed.saturating_sub(host_time),
                                used,
                                &mut idle,
                            );
                            self.check(host_time, &cancelled)?;
                        }
                        paused.resume(&mut self.store, &[Val::I32(len)])?
                    }
                };
            }
        })();
        match outcome {
            Ok(value) => {
                report.status = Status::Ok;
                report.error = None;
                report.value = Some(value);
                report.tracker_refresh_requested = queued;
            }
            Err(Stop::Timeout(message)) => {
                report.status = Status::Timeout;
                report.error = Some(message.into());
            }
            Err(Stop::Fault(message)) => {
                report.status = Status::Error;
                report.error = Some(message.into());
            }
            Err(Stop::Denied(denial)) => {
                let denied = RunResult::from_denial(denial);
                report.status = denied.status;
                report.error = denied.error;
                report.host_cancellation = denied.host_cancellation;
            }
        }
        report.fuel_used = self
            .limits
            .fuel
            .saturating_sub(unissued + self.store.get_fuel().unwrap_or(0));
        report.memory_bytes = self.memory.data_size(&self.store) as u64;
        report.supervisor_elapsed_ms = self.started.elapsed().as_secs_f64() * 1000.0;
        report.effective_limits = Some(self.limits);
        report
    }
}

fn dispatch(
    store: &mut Store<State>,
    memory: Memory,
    broker: &mut impl FnMut(Request) -> Result<Response, Denied>,
    report: &mut RunResult,
    queued: &mut bool,
    profile: Profile,
) -> Result<i32, Stop> {
    let [rp, rl, op, oc] = store
        .data_mut()
        .call
        .take()
        .ok_or(Stop::Fault("unexpected host trap"))?;
    let bytes = memory.data(&*store);
    if rp < 0
        || !(0..=MAX_REQUEST as i32).contains(&rl)
        || op < 0
        || !(MAX_RESPONSE as i32..=MAX_REQUEST as i32).contains(&oc)
        || rp as usize + rl as usize > bytes.len()
        || op as usize + oc as usize > bytes.len()
    {
        return Ok(-1);
    }
    // Typed decoding owns all data before the reply can overlap its input.
    let response = match Request::decode(&bytes[rp as usize..rp as usize + rl as usize]) {
        Ok(request) if profile == Profile::Terminal && !request.capability().is_interactive() => {
            Response::error("not an interactive capability")
        }
        Ok(request) => {
            let refresh = request == Request::TrackersRefresh;
            let response = broker(request).map_err(Stop::Denied)?;
            *queued |= refresh
                && matches!(
                    response,
                    Response::Queued {
                        ok: true,
                        queued: true
                    }
                );
            response
        }
        Err(_) => Response::error("request or capability denied"),
    };
    let encoded =
        serde_json::to_vec(&response).map_err(|_| Stop::Fault("invalid broker response"))?;
    if encoded.len() > MAX_RESPONSE {
        return Ok(-2);
    }
    // Do not retain terminal input or copies of image and network payloads.
    if profile == Profile::Ordinary {
        report.responses.push(response);
    }
    memory
        .write(store, op as usize, &encoded)
        .map_err(|_| Stop::Fault("invalid reply buffer"))?;
    Ok(encoded.len() as i32)
}

#[cfg(test)]
mod tests;
