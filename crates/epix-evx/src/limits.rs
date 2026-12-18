//! Host policy for per-invocation limits.
//!
//! A declaration *requests* limits and the wrapper may *propose* them; what a
//! grant stores and a broker enforces is the host's own ceiling applied on
//! top. Ordinary programs use [`HOST_CEILING`]. Interactive terminals
//! have a separate ceiling for the lifetime of one foreground session.
//! Within the ceiling the publisher's request is honoured as asked,
//! because a program tuned for a 2 MiB heap does not become safer by being
//! given 64 MiB it never touches.
//!
//! `evx_api::Limits::validate` bounds what any limits object may say at all
//! (it is what the declaration parser and the durable state apply); the
//! ceiling here is narrower and is the production policy the `evx-api`
//! comment leaves to the host.

use evx_api::{Capability, Limits};
use std::collections::BTreeSet;

/// Interactive runs keep one guest alive for keyboard input. Only a
/// foreground grant with no file helpers can use these higher limits.
#[cfg(not(mobile_evx))]
const TERMINAL_CEILING: Limits = Limits {
    memory_bytes: 192 * 1024 * 1024,
    fuel: 1_000_000_000_000,
    host_calls: 16_384,
    wall_seconds: 600.0,
    host_call_seconds: 30.0,
    process_cpu_seconds: 180.0,
    process_rss_bytes: 1024 * 1024 * 1024,
    storage_bytes: 0,
};

pub(crate) fn ceiling(caps: &BTreeSet<Capability>) -> Limits {
    // Only a foreground text terminal without workspace or job helpers
    // may use the larger interpreter budget. Ordinary grants keep their cap.
    #[cfg(mobile_evx)]
    if caps.contains(&Capability::TerminalIo)
        && !caps.contains(&Capability::SessionBinary)
        && caps.iter().all(|cap| cap.is_interactive())
    {
        let mut limit = evx_mobile::TERMINAL_CEILING;
        if !caps.contains(&Capability::TerminalStorage) {
            limit.storage_bytes = 0;
        }
        return limit;
    }
    #[cfg(not(mobile_evx))]
    if caps.iter().any(|cap| cap.is_channel()) && caps.iter().all(|cap| cap.is_interactive()) {
        let mut limit = TERMINAL_CEILING;
        if caps.contains(&Capability::TerminalStorage) {
            limit.storage_bytes = 4 * 1024 * 1024;
        }
        return limit;
    }
    let _ = caps;
    HOST_CEILING
}

/// Ordinary desktop execution ceiling. Each field caps the
/// same field of a requested [`Limits`]; see [`clamp`].
///
/// The values are a desktop node's: a worker may hold 64 MiB of linear
/// memory, burn a billion fuel units, make 256 broker calls, keep 16 MiB in
/// its workspace, run for 30 wall seconds with 5 seconds per broker call,
/// and the worker and helper together may use 30 CPU seconds and 512 MiB
/// resident. `host_call_seconds` is below `wall_seconds` so the clamped
/// result always satisfies `Limits::validate`'s ordering rule.
#[cfg(not(mobile_evx))]
pub const HOST_CEILING: Limits = Limits {
    memory_bytes: 64 * 1024 * 1024,
    fuel: 1_000_000_000,
    host_calls: 256,
    storage_bytes: 16 * 1024 * 1024,
    wall_seconds: 30.0,
    host_call_seconds: 5.0,
    process_cpu_seconds: 30.0,
    process_rss_bytes: 512 * 1024 * 1024,
};

/// Mobile limits apply to the interpreted guest. Process-level metrics are
/// unavailable in a shared address space. A CPU time budget also caps wall time.
#[cfg(mobile_evx)]
pub const HOST_CEILING: Limits = Limits {
    memory_bytes: evx_mobile::MAX_MEMORY,
    fuel: evx_mobile::MAX_FUEL,
    host_calls: evx_mobile::MAX_CALLS,
    storage_bytes: (evx_api::MAX_FILE * evx_api::MAX_ENTRIES) as u64,
    wall_seconds: 30.0,
    host_call_seconds: 5.0,
    process_cpu_seconds: 30.0,
    process_rss_bytes: 512 * 1024 * 1024,
};

/// Most background occurrences one xite may start per UTC day, host-wide
/// policy like [`HOST_CEILING`] and just as fixed: a 5-minute job fills it
/// exactly, a faster one waits with `daily_budget` in its status until the
/// next UTC day. Counted in the durable state, so a restart cannot refill
/// it. Kept beside `HOST_CEILING` rather than inside it because that is the
/// per-invocation `evx_api::Limits` wire type, which a broker enforces and
/// a declaration may request; a per-day count is neither.
pub const BACKGROUND_RUNS_PER_DAY: u32 = 288;

/// Most background occurrences the scheduler keeps running at once across
/// every xite. Two is enough for a desktop node to make progress on one
/// xite while another's job runs, and little enough that background work
/// can never take the machine; the per-xite run lock keeps each xite at
/// one, so this is also the most xites running in the background at once.
pub const BACKGROUND_WORKERS: usize = if cfg!(mobile_evx) { 1 } else { 2 };

/// Apply the ordinary host ceiling. For a terminal, use `clamp_for`
/// with the capabilities approved for that grant.
///
/// A request that does not pass `Limits::validate` is refused, not repaired:
/// a `wall_seconds` of zero or a NaN deadline is not a request for the
/// ceiling, it is a malformed request, and clamping it would turn garbage
/// into a grant. The result is validated again because the ceiling is host
/// policy that must itself be a legal limits object; a build whose ceiling
/// is not would refuse every grant rather than store one it cannot enforce.
pub fn clamp(requested: &Limits) -> Result<Limits, String> {
    clamp_for(requested, &BTreeSet::new())
}

pub(crate) fn clamp_for(requested: &Limits, caps: &BTreeSet<Capability>) -> Result<Limits, String> {
    let ceiling = ceiling(caps);
    requested
        .validate()
        .map_err(|denied| format!("requested limits refused: {denied}"))?;
    let clamped = requested.restricted_to(&ceiling);
    clamped
        .validate()
        .map_err(|denied| format!("host limit ceiling is not a valid limits object: {denied}"))?;
    Ok(clamped)
}

/// A one-time token binds the exact terminal budget, so refuse any request
/// that would change when the host applies its ceiling.
pub(crate) fn validate_once_limits(
    selected: &Limits,
    caps: &BTreeSet<Capability>,
) -> Result<(), String> {
    if !caps.iter().any(|cap| cap.is_channel()) || clamp_for(selected, caps)? != *selected {
        return Err("custom one-time limits require a supported terminal budget".into());
    }
    Ok(())
}

/// Earlier terminal.storage grants predate configurable quotas. They
/// record zero workspace bytes and allow the original 2 MiB snapshot.
/// Only the dedicated persistent program has this capability.
pub(crate) fn approved_limits(grant: &Limits, caps: &BTreeSet<Capability>) -> Result<Limits, String> {
    let mut approved = clamp_for(grant, caps)?;
    if approved.storage_bytes == 0 && caps.contains(&Capability::TerminalStorage)
        && ceiling(caps).storage_bytes > 0
    {
        approved.storage_bytes = 2 * 1024 * 1024;
    }
    Ok(approved)
}

/// The field-wise largest of several requests: what a whole xite asks for
/// when its programs ask for different things. One grant covers every
/// program of a xite, so its limits must let the most demanding declared
/// program run; a program is never given less than it declared just because
/// a sibling declared less. `None` when there is nothing to combine, since
/// a xite with no usable program has no request to honour.
pub fn combine<'a>(requests: impl IntoIterator<Item = &'a Limits>) -> Option<Limits> {
    let mut combined: Option<Limits> = None;
    for request in requests {
        combined = Some(match combined {
            None => request.clone(),
            Some(current) => Limits {
                memory_bytes: current.memory_bytes.max(request.memory_bytes),
                fuel: current.fuel.max(request.fuel),
                host_calls: current.host_calls.max(request.host_calls),
                storage_bytes: current.storage_bytes.max(request.storage_bytes),
                wall_seconds: current.wall_seconds.max(request.wall_seconds),
                host_call_seconds: current.host_call_seconds.max(request.host_call_seconds),
                process_cpu_seconds: current.process_cpu_seconds.max(request.process_cpu_seconds),
                process_rss_bytes: current.process_rss_bytes.max(request.process_rss_bytes),
            },
        });
    }
    combined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ceiling_is_itself_a_valid_limits_object() {
        HOST_CEILING.validate().unwrap();
        assert_eq!(clamp(&HOST_CEILING).unwrap(), HOST_CEILING);
    }

    #[test]
    fn a_request_within_the_ceiling_is_kept_as_asked() {
        let requested = Limits::default();
        assert_eq!(clamp(&requested).unwrap(), requested);
    }

    #[test]
    fn one_time_limits_require_a_channel_and_an_exact_budget() {
        let caps = BTreeSet::from([Capability::TerminalIo]);
        let mut selected = Limits { storage_bytes: 0, ..Limits::default() };
        validate_once_limits(&selected, &caps).unwrap();
        assert!(validate_once_limits(&selected, &BTreeSet::new()).is_err());
        selected.process_cpu_seconds = ceiling(&caps).process_cpu_seconds + 1.0;
        selected.validate().unwrap();
        assert!(validate_once_limits(&selected, &caps).is_err());
    }

    #[test]
    fn a_request_beyond_the_ceiling_is_cut_to_it_field_by_field() {
        let requested = Limits {
            memory_bytes: 256 * 1024 * 1024,
            fuel: 1_000_000_000_000,
            host_calls: 1024,
            storage_bytes: 1024 * 1024 * 1024,
            wall_seconds: 600.0,
            host_call_seconds: 60.0,
            process_cpu_seconds: 300.0,
            process_rss_bytes: 4 * 1024 * 1024 * 1024,
        };
        requested.validate().unwrap();
        assert_eq!(clamp(&requested).unwrap(), HOST_CEILING);
        // One field over, the rest untouched.
        let one = Limits { wall_seconds: 120.0, ..Limits::default() };
        let clamped = clamp(&one).unwrap();
        assert_eq!(clamped.wall_seconds, HOST_CEILING.wall_seconds);
        assert_eq!(clamped.memory_bytes, one.memory_bytes);
    }

    #[test]
    fn a_malformed_request_is_refused_rather_than_repaired() {
        assert!(clamp(&Limits { wall_seconds: 0.0, ..Limits::default() }).is_err());
        assert!(clamp(&Limits { wall_seconds: f64::NAN, ..Limits::default() }).is_err());
        let inverted = Limits { host_call_seconds: 1.5, wall_seconds: 1.0, ..Limits::default() };
        assert!(clamp(&inverted).is_err());
    }

    #[test]
    fn combining_requests_takes_the_largest_of_each_field() {
        let a = Limits { fuel: 5, wall_seconds: 3.0, ..Limits::default() };
        let b = Limits { fuel: 7, memory_bytes: 2 * 1024 * 1024, ..Limits::default() };
        let combined = combine([&a, &b]).unwrap();
        assert_eq!(combined.fuel, 7);
        assert_eq!(combined.wall_seconds, 3.0);
        assert_eq!(combined.memory_bytes, 2 * 1024 * 1024);
        assert!(combine(std::iter::empty::<&Limits>()).is_none());
    }
}
