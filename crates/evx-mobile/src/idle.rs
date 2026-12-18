//! Pace *resumption* after an empty input poll. A program can spend a
//! surprising amount of fuel and interpreter time between two idle reads.
//! Neither the signed limits nor the guest's requested I/O timeout changes.
use evx_api::{Denied, Limits, Request, Response};
use std::time::{Duration, Instant};

// Bound the impact of one expensive poll. Real input interrupts this delay.
const MAX_PAUSE: Duration = Duration::from_secs(2);
const FOLLOW_UP: Duration = Duration::from_millis(1500);

#[derive(Default)]
pub(super) struct Pacer {
    last: Option<Sample>,
    interval: f64,
    quiet_after: Duration,
}

#[derive(Clone, Copy)]
struct Sample {
    elapsed: Duration,
    active: Duration,
    fuel: u64,
}

impl Pacer {
    pub(super) fn exchange(
        &mut self,
        request: Request,
        broker: &mut impl FnMut(Request) -> Result<Response, Denied>,
        started: Instant,
        host_time: &mut Duration,
        empty_poll: &mut bool,
    ) -> Result<Response, Denied> {
        let waiting = matches!(&request, Request::TerminalIo { output, wait_ms }
            if output.is_empty() && *wait_ms > 0);
        let wrote = matches!(&request, Request::TerminalIo { output, .. } if !output.is_empty());
        let before = Instant::now();
        let response = broker(request);
        *host_time += before.elapsed();
        if let Ok(Response::Terminal { ok: true, input }) = &response {
            if wrote || !input.is_empty() {
                self.activity(started.elapsed());
            } else {
                *empty_poll = waiting && started.elapsed() >= self.quiet_after;
            }
        }
        response
    }

    fn activity(&mut self, elapsed: Duration) {
        // Exclude the command from the next poll sample but retain the
        // learned interval. Relearning it on every keystroke lets repeated
        // interactive bursts spend the budget reserved for later work.
        self.last = None;
        self.quiet_after = elapsed + FOLLOW_UP;
    }

    pub(super) fn pause(
        &mut self,
        limits: &Limits,
        elapsed: Duration,
        active: Duration,
        fuel: u64,
        idle: &mut impl FnMut(Duration),
    ) -> Duration {
        let sample = Sample {
            elapsed,
            active,
            fuel,
        };
        let delay = self.delay(limits, sample);
        if delay.is_zero() {
            return Duration::ZERO;
        }
        let start = Instant::now();
        idle(delay);
        let paused = start.elapsed();
        // The previous pause is neither work nor part of the next poll.
        self.last = Some(Sample {
            elapsed: elapsed + paused,
            ..sample
        });
        paused
    }

    fn delay(&mut self, limits: &Limits, current: Sample) -> Duration {
        // Exclude startup. Only a second empty poll establishes a rate.
        let Some(last) = self.last.replace(current) else {
            return Duration::ZERO;
        };
        let left = Duration::from_secs_f64(limits.wall_seconds).saturating_sub(current.elapsed);
        let fuel_left = limits.fuel.saturating_sub(current.fuel);
        let active_left = limits.process_cpu_seconds - current.active.as_secs_f64();
        if fuel_left == 0 || active_left <= 0.0 || left.is_zero() {
            return Duration::ZERO;
        }
        let fuel_share = current.fuel.saturating_sub(last.fuel) as f64 / fuel_left as f64;
        let active_share = current.active.saturating_sub(last.active).as_secs_f64() / active_left;
        // Aim to spend a quarter of the remaining budget on idle work.
        // Smooth periodic timer and checkpoint work over ~16 idle polls.
        // Keep headroom for input and shutdown throughout the last half.
        let horizon = left.as_secs_f64().max(limits.wall_seconds / 2.0);
        let interval = 4.0 * horizon * fuel_share.max(active_share);
        self.interval += (interval - self.interval) / 16.0;
        let period = Duration::from_secs_f64(self.interval.min(MAX_PAUSE.as_secs_f64()));
        period
            .saturating_sub(current.elapsed.saturating_sub(last.elapsed))
            .min(left)
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Instant, Pacer, Request, Response, Sample, MAX_PAUSE};
    use crate::TERMINAL_CEILING;

    #[test]
    fn terminal_activity_keeps_the_idle_rate_and_gives_follow_up_work_time() {
        for (output, input) in [("41", ""), ("", "42")] {
            let mut pacer = Pacer {
                last: Some(Sample {
                    elapsed: Duration::ZERO,
                    active: Duration::ZERO,
                    fuel: 0,
                }),
                interval: 1.0,
                ..Pacer::default()
            };
            let mut host_time = Duration::ZERO;
            let mut exchange = |output: &str, input: &str, started| {
                let mut empty = false;
                pacer
                    .exchange(
                        Request::TerminalIo {
                            output: output.into(),
                            wait_ms: 100,
                        },
                        &mut |_| {
                            Ok(Response::Terminal {
                                ok: true,
                                input: input.into(),
                            })
                        },
                        started,
                        &mut host_time,
                        &mut empty,
                    )
                    .unwrap();
                empty
            };
            assert!(!exchange(output, input, Instant::now()));
            assert!(!exchange("", "", Instant::now()));
            assert!(exchange("", "", Instant::now() - Duration::from_secs(3)));
            assert!(pacer.last.is_none());
            assert!((pacer.interval - 1.0).abs() < f64::EPSILON);
        }
    }

    #[test]
    fn periodic_work_fits_a_full_wall_budget_on_fast_and_slow_interpreters() {
        let limits = TERMINAL_CEILING;
        // A virtual clock allows testing an entire session without sleeping.
        // Boot first, then exercise cheap reads punctuated by expensive
        // timer work every ten polls. Vary interpreter speed independently
        // of the fuel charge for executing the same sequence.
        for boot in [10, 30] {
            let mut clock = Sample {
                elapsed: Duration::from_secs(boot),
                active: Duration::from_secs(boot),
                fuel: 100_000_000_000,
            };
            let mut pacer = Pacer::default();
            let mut polls = 0;
            let end = Duration::from_secs_f64(limits.wall_seconds);
            assert!(pacer.delay(&limits, clock).is_zero());
            while clock.elapsed < end {
                polls += 1;
                let fuel = if polls % 10 == 0 {
                    2_250_000_000
                } else {
                    50_000_000
                };
                let work = Duration::from_nanos(fuel * boot / 100);
                clock.elapsed += work + Duration::from_millis(100);
                clock.active += work;
                clock.fuel += fuel;
                let delay = pacer.delay(&limits, clock);
                assert!(delay <= MAX_PAUSE.min(end.saturating_sub(clock.elapsed)));
                clock.elapsed += delay;
                pacer.last = Some(clock);
            }
            assert!(polls > 100);
            assert!(clock.fuel < limits.fuel);
            assert!(clock.active.as_secs_f64() < limits.process_cpu_seconds);
        }
    }

    #[test]
    fn repeated_commands_leave_capacity_for_a_final_checkpoint() {
        let limits = TERMINAL_CEILING;
        let mut pacer = Pacer::default();
        let mut clock = Sample {
            elapsed: Duration::from_secs(10),
            active: Duration::from_secs(10),
            fuel: 100_000_000_000,
        };
        // Each burst includes typing, the command and its follow-up work.
        // Model the long quiet stretches as 100 ms reads with timer work.
        for second in [20, 32, 89, 165, 241, 279, 290] {
            while clock.elapsed < Duration::from_secs(second) {
                clock.elapsed += Duration::from_millis(127);
                clock.active += Duration::from_millis(27);
                clock.fuel += 270_000_000;
                clock.elapsed += pacer.delay(&limits, clock);
                pacer.last = Some(clock);
            }
            pacer.activity(clock.elapsed);
            clock.elapsed += Duration::from_secs(4);
            clock.active += Duration::from_millis(1600);
            clock.fuel += 16_000_000_000;
        }
        assert!(clock.fuel + 10_000_000_000 < limits.fuel);
        assert!(clock.active.as_secs_f64() + 1.0 < limits.process_cpu_seconds);
    }

    #[test]
    fn cheap_polls_and_exhausted_budgets_never_pause() {
        let mut pacer = Pacer::default();
        let limits = TERMINAL_CEILING;
        let mut sample = Sample {
            elapsed: Duration::ZERO,
            active: Duration::ZERO,
            fuel: 0,
        };
        for n in 1..=32 {
            sample.elapsed = Duration::from_millis(100 * n);
            sample.active = Duration::from_micros(20 * n);
            sample.fuel = n * 100;
            assert!(pacer.delay(&limits, sample).is_zero());
        }
        sample.fuel = limits.fuel;
        assert!(pacer.delay(&limits, sample).is_zero());
    }
}
