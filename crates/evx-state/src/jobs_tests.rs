//! Tests for the Milestone 3 schedule model: slot arithmetic, job
//! registration, occurrence claims and finishes, recovery listings, the
//! daily budget and the version 3 migration. No live xites, keys, clocks or
//! destinations: every `now` is a number the test chooses.

use std::collections::BTreeSet;

use evx_api::{Capability, Limits};
use evx_declaration::{Anchor, Missed, Schedule};
use serde_json::{json, Value};

use crate::{
    connect, DurableState, Error, Invocation, InvocationStatus, JobRow, JobSpec, Slot, XiteGrant,
    DAILY_RUN_RETENTION_DAYS, MAX_JOBS, MAX_JOB_CONCURRENCY, MAX_JOB_ID,
    RETAINED_OCCURRENCES_PER_JOB, SCHEMA, SCHEMA_VERSION, SECONDS_PER_DAY,
};

const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
/// 2023-11-14T22:13:20Z: day 19676 since the epoch, 80000 seconds into it.
const NOW: u64 = 1_700_000_000;
const PERIOD: u64 = 60;

struct Fixture {
    _temp: tempfile::TempDir,
    db_path: std::path::PathBuf,
    state: DurableState,
}

fn fixture() -> Fixture {
    let temp = tempfile::Builder::new()
        .prefix("evx-jobs-test-")
        .tempdir()
        .unwrap();
    let db_path = temp.path().join("host.sqlite");
    let state = DurableState::open(&db_path).unwrap();
    Fixture {
        _temp: temp,
        db_path,
        state,
    }
}

fn grant(xite: &str) -> XiteGrant {
    XiteGrant {
        xite: xite.to_owned(),
        tracker_signer: None,
        network_digest: None,
        tracker_urls: None,
        publisher: "1PublisherAddressXXXXXXXXXXXXXXXXX".to_owned(),
        enabled: true,
        capabilities: BTreeSet::from([Capability::WorkspaceRead]),
        runtime_profiles: BTreeSet::from(["wasm-core-v1".to_owned()]),
        limits: Limits::default(),
        allow_run_once: true,
        allow_background: true,
        created_unix: NOW - 1000,
        expires_unix: None,
        label: "bradley@laptop".to_owned(),
    }
}

fn interval(seconds: u64, missed: Missed) -> Schedule {
    Schedule::Interval {
        seconds,
        anchor: Anchor::UnixEpoch,
        missed,
    }
}

fn spec(job: &str, seconds: u64, missed: Missed) -> JobSpec {
    JobSpec {
        job: job.to_owned(),
        program: "main".to_owned(),
        schedule: interval(seconds, missed),
        max_concurrency: 1,
    }
}

fn schedule_value(seconds: u64) -> Value {
    serde_json::to_value(interval(seconds, Missed::Skip)).unwrap()
}

/// A granted xite with one registered job `sync` every `PERIOD` seconds.
fn granted_job(f: &Fixture, xite: &str, missed: Missed) -> JobRow {
    f.state.set_xite_grant(&grant(xite)).unwrap();
    f.state
        .set_jobs(xite, DIGEST_A, &[spec("sync", PERIOD, missed)], NOW)
        .unwrap();
    job(&f.state, xite, "sync")
}

fn job(state: &DurableState, xite: &str, job: &str) -> JobRow {
    state
        .jobs(xite)
        .unwrap()
        .into_iter()
        .find(|row| row.job == job)
        .unwrap()
}

fn request(row: &JobRow, slot: &Slot) -> Value {
    json!({
        "job": row.job,
        "slot": slot.index,
        "program": row.program,
        "declaration_digest": row.declaration_digest,
    })
}

/// Claim the slot `now` falls in for the job, re-reading the row first the
/// way the scheduler does.
fn claim(state: &DurableState, xite: &str, name: &str, now: u64) -> crate::Result<Invocation> {
    let row = job(state, xite, name);
    let slot = DurableState::slot_at(&row.schedule, now).unwrap();
    state.claim_occurrence(xite, &row, &slot, &request(&row, &slot), now)
}

fn finish(state: &DurableState, invocation: &Invocation, failed: bool) -> crate::Result<()> {
    let next = (invocation
        .occurrence
        .rsplit('.')
        .next()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        + 1)
        * PERIOD;
    state.finish_occurrence(
        invocation,
        &json!({"status": if failed { "error" } else { "ok" }}),
        Some(next),
        failed,
    )
}

fn invocation_status(state: &DurableState, xite: &str, occurrence: &str) -> InvocationStatus {
    state
        .snapshot(xite)
        .unwrap()
        .invocations
        .into_iter()
        .find(|row| row.occurrence == occurrence)
        .unwrap()
        .status
}

#[test]
fn effect_unknown_completion_atomically_pauses_the_job_after_re_registration() {
    for re_register in [false, true] {
        let f = fixture();
        granted_job(&f, "game-a", Missed::Skip);
        let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
        if re_register {
            f.state
                .set_jobs("game-a", DIGEST_B, &[spec("sync", 3600, Missed::Skip)], NOW)
                .unwrap();
        }
        f.state
            .finish_occurrence(&invocation, &json!({"status":"effect_unknown"}), None, true)
            .unwrap();
        let reopened = DurableState::open(&f.db_path).unwrap();
        assert_eq!(
            invocation_status(&reopened, "game-a", &invocation.occurrence),
            InvocationStatus::Completed
        );
        assert_eq!(
            job(&reopened, "game-a", "sync").paused_reason.as_deref(),
            Some("reconcile_required")
        );
    }
}

#[test]
fn quarantined_completion_requires_reconciliation_without_an_unknown_effect_flag() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    f.state
        .finish_occurrence(
            &invocation,
            &json!({"status":"quarantined", "effect_outcome_unknown":false}),
            None,
            true,
        )
        .unwrap();
    assert_eq!(
        job(&f.state, "game-a", "sync").paused_reason.as_deref(),
        Some("reconcile_required")
    );
}

#[test]
fn unknown_effect_flag_requires_reconciliation_even_with_another_status() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    f.state
        .finish_occurrence(
            &invocation,
            &json!({"status":"error", "effect_outcome_unknown":true}),
            None,
            true,
        )
        .unwrap();
    assert_eq!(
        job(&f.state, "game-a", "sync").paused_reason.as_deref(),
        Some("reconcile_required")
    );
}

#[test]
fn untyped_false_or_nested_effect_flags_do_not_pause_normal_completion() {
    for result in [
        json!({"status":"ok", "effect_outcome_unknown":false}),
        json!({"status":"ok", "effect_outcome_unknown":"true"}),
        json!({"status":"ok", "value":{"effect_outcome_unknown":true}}),
    ] {
        let f = fixture();
        granted_job(&f, "game-a", Missed::Skip);
        let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
        f.state
            .finish_occurrence(&invocation, &result, None, false)
            .unwrap();
        assert_eq!(job(&f.state, "game-a", "sync").paused_reason, None);
    }
}

#[test]
fn migration_recognizes_quarantine_and_unknown_effect_flags_for_absent_jobs() {
    for result in [
        json!({"status":"quarantined"}),
        json!({"status":"error", "effect_outcome_unknown":true}),
    ] {
        let f = fixture();
        granted_job(&f, "game-a", Missed::Skip);
        let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
        // Model the persisted completion before reconciliation understood
        // the independent outcome flag and quarantine status.
        f.state.commit(&invocation, &result, &[], None).unwrap();
        f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
        connect(&f.db_path)
            .unwrap()
            .execute_batch("DROP TABLE job_reconciliation; PRAGMA user_version=6;")
            .unwrap();
        let reopened = DurableState::open(&f.db_path).unwrap();
        reopened
            .set_jobs(
                "game-a",
                DIGEST_A,
                &[spec("sync", PERIOD, Missed::Skip)],
                NOW + PERIOD,
            )
            .unwrap();
        assert_eq!(
            job(&reopened, "game-a", "sync").paused_reason.as_deref(),
            Some("reconcile_required")
        );
    }
}

#[test]
fn abandon_uncertain_closes_revoked_work_and_pauses_atomically() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    granted_job(&f, "game-b", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    f.state.mark_execution_started(&invocation).unwrap();
    f.state.revoke("game-a").unwrap();
    f.state
        .abandon_uncertain(&invocation, "host stopped after admission")
        .unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    let snapshot = reopened.snapshot("game-a").unwrap();
    let row = &snapshot.invocations[0];
    assert!(row.execution_started);
    assert_eq!(row.status, InvocationStatus::Completed);
    assert_eq!(row.response.as_ref().unwrap()["status"], "effect_unknown");
    assert!(snapshot.outbox.is_empty());
    assert_eq!(
        job(&reopened, "game-a", "sync").paused_reason.as_deref(),
        Some("reconcile_required")
    );
    assert_eq!(job(&reopened, "game-b", "sync").paused_reason, None);
    reopened
        .abandon_uncertain(&invocation, "second close is harmless")
        .unwrap();
    assert_eq!(
        reopened.snapshot("game-a").unwrap().invocations,
        snapshot.invocations
    );
}

#[test]
fn abandon_uncertain_refuses_a_stale_token_without_pausing() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let old = claim(&f.state, "game-a", "sync", NOW).unwrap();
    let recovered = f.state.recover(&old).unwrap();
    assert!(matches!(
        f.state.abandon_uncertain(&old, "stale"),
        Err(Error::Conflict(_))
    ));
    assert_eq!(job(&f.state, "game-a", "sync").paused_reason, None);
    assert!(matches!(
        f.state.abandon_uncertain(&recovered, "bad\nmessage"),
        Err(Error::Invalid(_))
    ));
    f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
    f.state
        .abandon_uncertain(&recovered, "job removed")
        .unwrap();
    assert_eq!(
        invocation_status(&f.state, "game-a", &recovered.occurrence),
        InvocationStatus::Completed
    );
}

#[test]
fn reconciliation_survives_removal_re_registration_and_completion_while_absent() {
    for mode in ["remove-after-finish", "finish-absent", "abandon-absent"] {
        let f = fixture();
        granted_job(&f, "game-a", Missed::Skip);
        let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
        if mode != "remove-after-finish" {
            f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
        }
        if mode == "abandon-absent" {
            f.state
                .abandon_uncertain(&invocation, "execution phase unknown")
                .unwrap();
        } else {
            f.state
                .finish_occurrence(&invocation, &json!({"status":"effect_unknown"}), None, true)
                .unwrap();
        }
        f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
        let reopened = DurableState::open(&f.db_path).unwrap();
        reopened
            .set_jobs(
                "game-a",
                DIGEST_B,
                &[spec("sync", 3600, Missed::Skip)],
                NOW + PERIOD,
            )
            .unwrap();
        assert_eq!(
            job(&reopened, "game-a", "sync").paused_reason.as_deref(),
            Some("reconcile_required"),
            "{mode}"
        );
        assert!(matches!(
            claim(&reopened, "game-a", "sync", NOW + PERIOD),
            Err(Error::Denied(_))
        ));
    }
}

#[test]
fn automatic_pause_updates_cannot_clear_reconciliation() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    f.state
        .finish_occurrence(&invocation, &json!({"status":"effect_unknown"}), None, true)
        .unwrap();
    f.state.set_job_paused("game-a", "sync", None).unwrap();
    f.state
        .set_job_paused("game-a", "sync", Some("declaration_unavailable"))
        .unwrap();
    assert_eq!(
        job(&f.state, "game-a", "sync").paused_reason.as_deref(),
        Some("reconcile_required")
    );
}

#[test]
fn only_explicit_resume_clears_a_readded_jobs_reconciliation_guard() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    f.state.abandon_uncertain(&invocation, "uncertain").unwrap();
    f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
    assert!(matches!(
        f.state.resume_job("game-a", "sync"),
        Err(Error::Conflict(_))
    ));
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW + PERIOD,
        )
        .unwrap();
    // The durable guard is also checked at claim, independently of the
    // display pause on the current registration.
    connect(&f.db_path)
        .unwrap()
        .execute("UPDATE jobs SET paused_reason=NULL WHERE xite='game-a'", [])
        .unwrap();
    assert!(matches!(
        claim(&f.state, "game-a", "sync", NOW + PERIOD),
        Err(Error::Denied(_))
    ));
    f.state.resume_job("game-a", "sync").unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    assert_eq!(job(&reopened, "game-a", "sync").paused_reason, None);
    assert!(
        claim(&reopened, "game-a", "sync", NOW + PERIOD)
            .unwrap()
            .fresh
    );
}

#[test]
fn version_six_migration_recovers_reconciliation_for_an_absent_job() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    f.state.abandon_uncertain(&invocation, "uncertain").unwrap();
    f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
    connect(&f.db_path)
        .unwrap()
        .execute_batch("DROP TABLE job_reconciliation; PRAGMA user_version=6;")
        .unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    reopened
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW + PERIOD,
        )
        .unwrap();
    assert_eq!(
        job(&reopened, "game-a", "sync").paused_reason.as_deref(),
        Some("reconcile_required")
    );
}

#[test]
fn full_reconciliation_storage_cannot_commit_without_its_guard() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    let conn = connect(&f.db_path).unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    for index in 0..crate::MAX_ROWS {
        conn.execute(
            "INSERT INTO job_reconciliation VALUES ('game-a',?1)",
            [format!("old-{index}")],
        )
        .unwrap();
    }
    conn.execute_batch("COMMIT").unwrap();
    assert!(matches!(
        f.state.abandon_uncertain(&invocation, "uncertain"),
        Err(Error::BudgetExceeded(_))
    ));
    assert_eq!(
        invocation_status(&f.state, "game-a", &invocation.occurrence),
        InvocationStatus::Running
    );
}

#[test]
fn publisher_registration_cannot_reset_operator_pause_or_enable_controls() {
    for disabled in [false, true] {
        let f = fixture();
        granted_job(&f, "game-a", Missed::Skip);
        if disabled {
            f.state.set_job_enabled("game-a", "sync", false).unwrap();
        } else {
            f.state
                .set_job_paused("game-a", "sync", Some("user_paused"))
                .unwrap();
        }
        f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
        let reopened = DurableState::open(&f.db_path).unwrap();
        reopened
            .set_jobs(
                "game-a",
                DIGEST_B,
                &[spec("sync", 3600, Missed::Skip)],
                NOW + PERIOD,
            )
            .unwrap();
        let row = job(&reopened, "game-a", "sync");
        assert_eq!(row.enabled, !disabled);
        assert_eq!(
            row.paused_reason.as_deref(),
            if disabled { None } else { Some("user_paused") }
        );
        assert!(matches!(
            claim(&reopened, "game-a", "sync", NOW + PERIOD),
            Err(Error::Denied(_))
        ));
    }
}

#[test]
fn automatic_pause_updates_cannot_overwrite_operator_pause() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    f.state
        .set_job_paused("game-a", "sync", Some("user"))
        .unwrap();
    f.state.set_job_paused("game-a", "sync", None).unwrap();
    f.state
        .set_job_paused("game-a", "sync", Some("declaration_unavailable"))
        .unwrap();
    assert_eq!(
        job(&f.state, "game-a", "sync").paused_reason.as_deref(),
        Some("user")
    );
}

#[test]
fn explicit_resume_preserves_disabled_control_until_explicit_enable() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    f.state.set_job_enabled("game-a", "sync", false).unwrap();
    f.state
        .set_job_paused("game-a", "sync", Some("user"))
        .unwrap();
    f.state.resume_job("game-a", "sync").unwrap();
    f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert!(!job(&f.state, "game-a", "sync").enabled);
    assert_eq!(job(&f.state, "game-a", "sync").paused_reason, None);
    f.state.set_job_enabled("game-a", "sync", true).unwrap();
    f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert!(claim(&f.state, "game-a", "sync", NOW).unwrap().fresh);
}

#[test]
fn version_seven_migration_preserves_existing_operator_controls() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    f.state.set_job_enabled("game-a", "sync", false).unwrap();
    f.state
        .set_job_paused("game-a", "sync", Some("user"))
        .unwrap();
    connect(&f.db_path)
        .unwrap()
        .execute_batch("DROP TABLE job_controls; PRAGMA user_version=7;")
        .unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    reopened.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
    reopened
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    let row = job(&reopened, "game-a", "sync");
    assert!(!row.enabled);
    assert_eq!(row.paused_reason.as_deref(), Some("user"));
}

#[test]
fn removed_job_cannot_replay_a_pruned_occurrence_after_clock_rollback() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    run_slots(&f.state, "game-a", "sync", NOW, PERIOD, 70);
    let oldest = DurableState::occurrence_id(
        "sync",
        &DurableState::slot_at(&schedule_value(PERIOD), NOW).unwrap(),
    );
    assert!(f
        .state
        .snapshot("game-a")
        .unwrap()
        .invocations
        .iter()
        .all(|row| row.occurrence != oldest));
    f.state
        .set_jobs("game-a", DIGEST_A, &[], NOW + 70 * PERIOD)
        .unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    reopened
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    let replay = claim(&reopened, "game-a", "sync", NOW);
    assert!(
        matches!(replay, Err(Error::Conflict(_))),
        "removing a job must not erase its durable replay guard: {replay:?}"
    );
}

#[test]
fn removed_job_cannot_replay_a_retained_occurrence_during_pruning() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    run_slots(&f.state, "game-a", "sync", NOW, PERIOD, 70);
    let oldest_retained = NOW + (70 - RETAINED_OCCURRENCES_PER_JOB as u64) * PERIOD;
    f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            oldest_retained,
        )
        .unwrap();
    let retried = claim(&f.state, "game-a", "sync", oldest_retained).unwrap();
    assert!(
        !retried.fresh,
        "pruning must not delete the occurrence being retried"
    );
    assert!(retried.completed);
}

#[test]
fn daily_budget_cannot_be_reset_by_rolling_back_beyond_retention() {
    let f = fixture();
    f.state.reserve_daily_run("game-a", NOW, 1).unwrap();
    let future = NOW + (DAILY_RUN_RETENTION_DAYS + 1) * SECONDS_PER_DAY;
    f.state.reserve_daily_run("game-a", future, 1).unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    let replay = reopened.reserve_daily_run("game-a", NOW, 1);
    assert!(
        matches!(replay, Err(Error::BudgetExceeded(_))),
        "pruning an old day must not grant it a fresh budget: {replay:?}"
    );
}

#[test]
fn version_four_migration_seeds_guards_before_jobs_can_be_removed() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    run_slots(&f.state, "game-a", "sync", NOW, PERIOD, 70);
    let conn = connect(&f.db_path).unwrap();
    conn.execute_batch("DROP TABLE job_guards; PRAGMA user_version=4;")
        .unwrap();
    drop(conn);
    let migrated = DurableState::open(&f.db_path).unwrap();
    assert_eq!(migrated.schema_version().unwrap(), SCHEMA_VERSION);
    migrated.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
    migrated
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert!(matches!(
        claim(&migrated, "game-a", "sync", NOW),
        Err(Error::Conflict(_))
    ));
    assert!(
        claim(&migrated, "game-a", "sync", NOW + 70 * PERIOD)
            .unwrap()
            .fresh
    );
}

#[test]
fn returning_to_an_old_cadence_keeps_its_pruned_slot_guard() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    run_slots(&f.state, "game-a", "sync", NOW, PERIOD, 70);
    f.state
        .set_jobs(
            "game-a",
            DIGEST_B,
            &[spec("sync", 3600, Missed::Skip)],
            NOW + 70 * PERIOD,
        )
        .unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert!(matches!(
        claim(&f.state, "game-a", "sync", NOW),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn retained_job_guards_are_bounded_without_deleting_replay_protection() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let mut conn = connect(&f.db_path).unwrap();
    let tx = conn.transaction().unwrap();
    for index in 0..crate::MAX_ROWS {
        tx.execute(
            "INSERT INTO job_guards VALUES (?1,?2,?3,?4)",
            rusqlite::params!["game-a", format!("old-{index}"), PERIOD, NOW],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    assert!(matches!(
        claim(&f.state, "game-a", "sync", NOW),
        Err(Error::BudgetExceeded(_))
    ));
    assert_eq!(f.state.snapshot("game-a").unwrap().grant.unwrap().used, 0);
}

macro_rules! assert_err {
    ($result:expr, $pattern:pat) => {{
        let result = $result;
        assert!(
            matches!(result, Err($pattern)),
            "expected {}, got {:?}",
            stringify!($pattern),
            result
        );
    }};
}

// Slots

#[test]
fn slot_at_puts_now_in_the_slot_the_anchor_and_period_define() {
    let slot = DurableState::slot_at(&schedule_value(60), 125).unwrap();
    assert_eq!(
        slot,
        Slot {
            index: 2,
            start_unix: 120,
            end_unix: 180
        }
    );
    let slot = DurableState::slot_at(&schedule_value(3600), NOW).unwrap();
    assert_eq!(slot.index, NOW / 3600);
    assert_eq!(slot.start_unix, (NOW / 3600) * 3600);
    assert_eq!(slot.end_unix, slot.start_unix + 3600);
    assert!(slot.start_unix <= NOW && NOW < slot.end_unix);
    let slot = DurableState::slot_at(&schedule_value(1), NOW).unwrap();
    assert_eq!(
        (slot.index, slot.start_unix, slot.end_unix),
        (NOW, NOW, NOW + 1)
    );
}

#[test]
fn daily_utc_uses_the_next_wall_clock_boundary_and_keeps_it_across_restarts() {
    let f = fixture();
    let site = "zinc";
    f.state.set_xite_grant(&grant(site)).unwrap();
    let mut task = spec("daily", 86400, Missed::Coalesce);
    task.schedule = Schedule::DailyUtc { minute: 720, missed: Missed::Coalesce };
    let schedule = serde_json::to_value(&task.schedule).unwrap();
    assert_eq!(DurableState::slot_at(&schedule, 0).unwrap().end_unix, 43_200);
    let before = DurableState::slot_at(&schedule, 129_599).unwrap();
    let noon = DurableState::slot_at(&schedule, 129_600).unwrap();
    assert_eq!((before.start_unix, before.end_unix), (43_200, 129_600));
    assert_eq!((noon.index, noon.end_unix), (before.index + 1, 216_000));
    assert_eq!(DurableState::slot_by_index(&schedule, noon.index).unwrap(), noon);
    f.state.set_jobs(site, DIGEST_A, &[task.clone()], 110_000).unwrap();
    assert_eq!(job(&f.state, site, "daily").next_due_unix, Some(129_600));
    let reopened = DurableState::open(&f.db_path).unwrap();
    reopened.set_jobs(site, DIGEST_A, &[task.clone()], 129_650).unwrap();
    assert_eq!(job(&reopened, site, "daily").next_due_unix, Some(129_600));
    task.schedule = Schedule::DailyUtc { minute: 735, missed: Missed::Coalesce };
    reopened.set_jobs(site, DIGEST_B, &[task], 129_650).unwrap();
    assert_eq!(job(&reopened, site, "daily").next_due_unix, Some(130_500));
}

#[test]
fn slot_at_exactly_a_boundary_starts_the_new_slot() {
    let before = DurableState::slot_at(&schedule_value(60), 119).unwrap();
    let boundary = DurableState::slot_at(&schedule_value(60), 120).unwrap();
    assert_eq!((before.index, before.end_unix), (1, 120));
    assert_eq!((boundary.index, boundary.start_unix), (2, 120));
    assert_eq!(
        DurableState::slot_at(&schedule_value(60), 0).unwrap().index,
        0
    );
}

#[test]
fn slot_at_refuses_a_schedule_it_cannot_slot() {
    for bad in [
        json!({"type": "cron", "expression": "* * * * *"}),
        json!({"type": "interval", "seconds": 0, "anchor": "unix_epoch", "missed": "skip"}),
        json!({"type": "interval", "seconds": 60, "anchor": "unix_epoch"}),
        json!({"type": "interval", "seconds": 60, "anchor": "unix_epoch", "missed": "skip", "jitter": 1}),
        json!({"type": "interval", "seconds": 60, "anchor": "start", "missed": "skip"}),
        json!({"type": "interval", "seconds": 60, "anchor": "unix_epoch", "missed": "backfill"}),
        json!({"type": "interval", "seconds": 1_000_000_001, "anchor": "unix_epoch", "missed": "skip"}),
        json!("every minute"),
        Value::Null,
    ] {
        assert_err!(DurableState::slot_at(&bad, NOW), Error::Invalid(_));
    }
    assert_err!(
        DurableState::slot_at(&schedule_value(60), (1 << 53) + 1),
        Error::Invalid(_)
    );
}

#[test]
fn occurrence_id_is_the_job_and_slot_index_and_identifier_safe() {
    let slot = DurableState::slot_at(&schedule_value(60), 125).unwrap();
    assert_eq!(DurableState::occurrence_id("sync", &slot), "sync.2");
    assert_eq!(DurableState::occurrence_id("a.b-c_d", &slot), "a.b-c_d.2");
    let widest = Slot {
        index: (1 << 53) - 1,
        start_unix: 0,
        end_unix: 0,
    };
    let longest = "j".repeat(MAX_JOB_ID);
    assert!(crate::identifier(&DurableState::occurrence_id(&longest, &widest)).is_ok());
    assert!(crate::identifier(&DurableState::occurrence_id(
        &format!("{longest}x"),
        &widest
    ))
    .is_err());
}

// Registration

#[test]
fn set_jobs_registers_every_job_due_in_its_current_slot() {
    let f = fixture();
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    let mut second = spec("report", 3600, Missed::Coalesce);
    second.program = "report".to_owned();
    second.max_concurrency = 2;
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip), second],
            NOW,
        )
        .unwrap();
    let rows = f.state.jobs("game-a").unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].job, "report");
    assert_eq!(rows[0].program, "report");
    assert_eq!(rows[0].max_concurrency, 2);
    assert_eq!(rows[0].next_due_unix, Some((NOW / 3600) * 3600));
    assert_eq!(
        rows[0].schedule,
        json!({"type": "interval", "seconds": 3600, "anchor": "unix_epoch", "missed": "coalesce"})
    );
    let sync = &rows[1];
    assert_eq!(sync.xite, "game-a");
    assert_eq!(sync.job, "sync");
    assert_eq!(sync.declaration_digest, DIGEST_A);
    assert!(sync.enabled);
    assert_eq!(sync.paused_reason, None);
    assert_eq!(sync.next_due_unix, Some((NOW / PERIOD) * PERIOD));
    assert_eq!(sync.last_slot, None);
    assert_eq!(sync.last_occurrence, None);
    assert_eq!(sync.failures, 0);
    assert_eq!(sync.updated_unix, NOW);
    assert!(f.state.jobs("game-b").unwrap().is_empty());
}

#[test]
fn set_jobs_replaces_vanished_jobs_and_keeps_last_slot_of_kept_ones() {
    let f = fixture();
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[
                spec("sync", PERIOD, Missed::Skip),
                spec("old", PERIOD, Missed::Skip),
            ],
            NOW,
        )
        .unwrap();
    let claimed = claim(&f.state, "game-a", "sync", NOW).unwrap();
    finish(&f.state, &claimed, true).unwrap();
    f.state
        .set_job_paused("game-a", "sync", Some("by user"))
        .unwrap();
    let mut changed = spec("sync", PERIOD, Missed::Coalesce);
    changed.program = "other".to_owned();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_B,
            &[changed, spec("new", PERIOD, Missed::Skip)],
            NOW + 5,
        )
        .unwrap();
    let rows = f.state.jobs("game-a").unwrap();
    assert_eq!(
        rows.iter().map(|row| row.job.as_str()).collect::<Vec<_>>(),
        ["new", "sync"]
    );
    let sync = &rows[1];
    assert_eq!(sync.last_slot, Some(NOW / PERIOD));
    assert_eq!(
        sync.last_occurrence.as_deref(),
        Some(claimed.occurrence.as_str())
    );
    assert_eq!(sync.failures, 1);
    assert_eq!(sync.next_due_unix, Some((NOW / PERIOD + 1) * PERIOD));
    assert_eq!(sync.paused_reason.as_deref(), Some("by user"));
    assert_eq!(sync.program, "other");
    assert_eq!(sync.declaration_digest, DIGEST_B);
    assert_eq!(sync.schedule["missed"], json!("coalesce"));
    assert_eq!(sync.updated_unix, NOW + 5);
    // The vanished job's occurrences are still on record.
    assert_eq!(f.state.snapshot("game-a").unwrap().invocations.len(), 1);
}

#[test]
fn set_jobs_restarts_the_slot_bookkeeping_when_the_period_changes() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let claimed = claim(&f.state, "game-a", "sync", NOW).unwrap();
    finish(&f.state, &claimed, true).unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", 3600, Missed::Skip)],
            NOW + 5,
        )
        .unwrap();
    let sync = job(&f.state, "game-a", "sync");
    assert_eq!(sync.last_slot, None);
    assert_eq!(sync.last_occurrence, None);
    assert_eq!(sync.failures, 1);
    assert_eq!(sync.next_due_unix, Some((NOW / 3600) * 3600));
    // Under the old period the hourly index would have read as a rollback.
    let again = claim(&f.state, "game-a", "sync", NOW + 5).unwrap();
    assert!(again.fresh);
    assert_eq!(again.occurrence, format!("sync.{}", NOW / 3600));
}

#[test]
fn set_jobs_refuses_malformed_registrations_before_any_write() {
    let f = fixture();
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    let mut bad_job = spec("sync", PERIOD, Missed::Skip);
    bad_job.job = "-sync".to_owned();
    let mut long_job = spec("sync", PERIOD, Missed::Skip);
    long_job.job = "j".repeat(MAX_JOB_ID + 1);
    let mut bad_program = spec("sync", PERIOD, Missed::Skip);
    bad_program.program = "a b".to_owned();
    let mut zero_concurrency = spec("sync", PERIOD, Missed::Skip);
    zero_concurrency.max_concurrency = 0;
    let mut wide_concurrency = spec("sync", PERIOD, Missed::Skip);
    wide_concurrency.max_concurrency = MAX_JOB_CONCURRENCY + 1;
    let cases: Vec<(&str, &str, Vec<JobSpec>, u64)> = vec![
        (
            "a b",
            DIGEST_A,
            vec![spec("sync", PERIOD, Missed::Skip)],
            NOW,
        ),
        (
            "game-a",
            "abc",
            vec![spec("sync", PERIOD, Missed::Skip)],
            NOW,
        ),
        ("game-a", DIGEST_A, vec![bad_job], NOW),
        ("game-a", DIGEST_A, vec![long_job], NOW),
        ("game-a", DIGEST_A, vec![bad_program], NOW),
        ("game-a", DIGEST_A, vec![zero_concurrency], NOW),
        ("game-a", DIGEST_A, vec![wide_concurrency], NOW),
        ("game-a", DIGEST_A, vec![spec("sync", 0, Missed::Skip)], NOW),
        (
            "game-a",
            DIGEST_A,
            vec![
                spec("sync", PERIOD, Missed::Skip),
                spec("sync", 1, Missed::Skip),
            ],
            NOW,
        ),
        (
            "game-a",
            DIGEST_A,
            vec![spec("sync", PERIOD, Missed::Skip)],
            (1 << 53) + 1,
        ),
        (
            "game-a",
            DIGEST_A,
            (0..=MAX_JOBS)
                .map(|n| spec(&format!("job{n}"), PERIOD, Missed::Skip))
                .collect(),
            NOW,
        ),
    ];
    for (xite, digest, jobs, now) in cases {
        assert_err!(
            f.state.set_jobs(xite, digest, &jobs, now),
            Error::Invalid(_)
        );
    }
    assert!(f.state.jobs("game-a").unwrap().is_empty());
    assert!(f.state.jobs("a b").unwrap().is_empty());
}

#[test]
fn job_rows_and_specs_refuse_unknown_fields_when_decoded() {
    let f = fixture();
    let row = granted_job(&f, "game-a", Missed::Skip);
    let mut row_json = serde_json::to_value(&row).unwrap();
    assert_eq!(
        serde_json::from_value::<JobRow>(row_json.clone()).unwrap(),
        row
    );
    row_json["pause_reason"] = json!("typo");
    assert!(serde_json::from_value::<JobRow>(row_json).is_err());
    let mut spec_json = serde_json::to_value(spec("sync", PERIOD, Missed::Skip)).unwrap();
    assert_eq!(
        serde_json::from_value::<JobSpec>(spec_json.clone()).unwrap(),
        spec("sync", PERIOD, Missed::Skip)
    );
    spec_json["schedule"]["jitter"] = json!(1);
    assert!(serde_json::from_value::<JobSpec>(spec_json).is_err());
}

// Due jobs

#[test]
fn due_jobs_requires_an_enabled_grant_that_allows_background_work() {
    let f = fixture();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert!(f.state.due_jobs(NOW).unwrap().is_empty(), "no grant");
    let mut foreground = grant("game-a");
    foreground.allow_background = false;
    f.state.set_xite_grant(&foreground).unwrap();
    assert!(f.state.due_jobs(NOW).unwrap().is_empty(), "no background");
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    assert_eq!(f.state.due_jobs(NOW).unwrap().len(), 1);
    let mut disabled = grant("game-a");
    disabled.enabled = false;
    f.state.set_xite_grant(&disabled).unwrap();
    assert!(f.state.due_jobs(NOW).unwrap().is_empty(), "disabled grant");
}

#[test]
fn due_jobs_skips_a_paused_or_disabled_job() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    f.state
        .set_job_paused("game-a", "sync", Some("reconcile_required"))
        .unwrap();
    assert!(f.state.due_jobs(NOW).unwrap().is_empty());
    assert_eq!(
        job(&f.state, "game-a", "sync").paused_reason.as_deref(),
        Some("reconcile_required")
    );
    f.state.resume_job("game-a", "sync").unwrap();
    assert_eq!(f.state.due_jobs(NOW).unwrap().len(), 1);
    f.state.set_job_enabled("game-a", "sync", false).unwrap();
    assert!(f.state.due_jobs(NOW).unwrap().is_empty());
    assert!(!job(&f.state, "game-a", "sync").enabled);
    f.state.set_job_enabled("game-a", "sync", true).unwrap();
    assert_eq!(f.state.due_jobs(NOW).unwrap().len(), 1);
}

#[test]
fn due_jobs_skips_an_expired_or_revoked_grant() {
    let f = fixture();
    let mut expiring = grant("game-a");
    expiring.expires_unix = Some(NOW + 10);
    f.state.set_xite_grant(&expiring).unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert_eq!(f.state.due_jobs(NOW + 9).unwrap().len(), 1);
    assert!(f.state.due_jobs(NOW + 10).unwrap().is_empty(), "expired");
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    assert_eq!(f.state.due_jobs(NOW + 10).unwrap().len(), 1);
    f.state.revoke_xite("game-a").unwrap();
    assert!(f.state.due_jobs(NOW + 10).unwrap().is_empty(), "revoked");
}

#[test]
fn due_jobs_honours_next_due_and_orders_by_it() {
    let f = fixture();
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    f.state.set_xite_grant(&grant("game-b")).unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    f.state
        .set_jobs(
            "game-b",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    let slot_start = (NOW / PERIOD) * PERIOD;
    assert!(f.state.due_jobs(slot_start - 1).unwrap().is_empty());
    assert_eq!(f.state.due_jobs(slot_start).unwrap().len(), 2);
    f.state
        .set_job_next_due("game-a", "sync", Some(NOW + 100))
        .unwrap();
    f.state
        .set_job_next_due("game-b", "sync", Some(NOW + 50))
        .unwrap();
    assert!(f.state.due_jobs(NOW + 49).unwrap().is_empty());
    let due = f.state.due_jobs(NOW + 100).unwrap();
    assert_eq!(
        due.iter().map(|row| row.xite.as_str()).collect::<Vec<_>>(),
        ["game-b", "game-a"]
    );
    f.state.set_job_next_due("game-a", "sync", None).unwrap();
    assert_eq!(f.state.due_jobs(NOW + 100).unwrap().len(), 1);
    assert_err!(
        f.state.set_job_next_due("game-a", "gone", None),
        Error::Conflict(_)
    );
}

#[test]
fn next_due_job_is_the_soonest_job_that_will_come_due_by_itself() {
    let f = fixture();
    assert_eq!(
        f.state.next_due_job(NOW).unwrap(),
        None,
        "nothing registered"
    );
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    f.state.set_xite_grant(&grant("game-b")).unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    f.state
        .set_jobs(
            "game-b",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    f.state
        .set_job_next_due("game-a", "sync", Some(NOW + 100))
        .unwrap();
    f.state
        .set_job_next_due("game-b", "sync", Some(NOW + 50))
        .unwrap();
    // Strictly after `now`: a job due at `now` is `due_jobs`' business.
    let next = f.state.next_due_job(NOW).unwrap().unwrap();
    assert_eq!(
        (next.xite.as_str(), next.next_due_unix),
        ("game-b", Some(NOW + 50))
    );
    let next = f.state.next_due_job(NOW + 50).unwrap().unwrap();
    assert_eq!(
        (next.xite.as_str(), next.next_due_unix),
        ("game-a", Some(NOW + 100))
    );
    assert_eq!(f.state.next_due_job(NOW + 100).unwrap(), None);
    // Paused, disabled, ungranted and expiring-first jobs are not waited for.
    f.state
        .set_job_paused("game-b", "sync", Some("user"))
        .unwrap();
    assert_eq!(f.state.next_due_job(NOW).unwrap().unwrap().xite, "game-a");
    f.state.resume_job("game-b", "sync").unwrap();
    f.state.set_job_enabled("game-b", "sync", false).unwrap();
    assert_eq!(f.state.next_due_job(NOW).unwrap().unwrap().xite, "game-a");
    f.state.set_job_enabled("game-b", "sync", true).unwrap();
    let mut expiring = grant("game-b");
    expiring.expires_unix = Some(NOW + 50);
    f.state.set_xite_grant(&expiring).unwrap();
    assert_eq!(f.state.next_due_job(NOW).unwrap().unwrap().xite, "game-a");
    expiring.expires_unix = Some(NOW + 51);
    f.state.set_xite_grant(&expiring).unwrap();
    assert_eq!(f.state.next_due_job(NOW).unwrap().unwrap().xite, "game-b");
    f.state.revoke_xite("game-b").unwrap();
    assert_eq!(f.state.next_due_job(NOW).unwrap().unwrap().xite, "game-a");
    let mut no_background = grant("game-a");
    no_background.allow_background = false;
    f.state.set_xite_grant(&no_background).unwrap();
    assert_eq!(f.state.next_due_job(NOW).unwrap(), None);
    assert_err!(f.state.next_due_job((1 << 53) + 1), Error::Invalid(_));
}

#[test]
fn job_xites_lists_every_xite_with_a_registration_whatever_its_state() {
    let f = fixture();
    assert!(f.state.job_xites().unwrap().is_empty());
    f.state.set_xite_grant(&grant("game-b")).unwrap();
    f.state
        .set_jobs(
            "game-b",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    // No grant at all for game-a: still listed, a wake for it is harmless.
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[
                spec("sync", PERIOD, Missed::Skip),
                spec("other", PERIOD, Missed::Skip),
            ],
            NOW,
        )
        .unwrap();
    f.state
        .set_job_paused("game-b", "sync", Some("user"))
        .unwrap();
    assert_eq!(f.state.job_xites().unwrap(), ["game-a", "game-b"]);
    f.state.set_jobs("game-a", DIGEST_A, &[], NOW).unwrap();
    assert_eq!(f.state.job_xites().unwrap(), ["game-b"]);
}

#[test]
fn occurrence_parts_accepts_only_a_job_occurrence() {
    assert_eq!(
        crate::occurrence_parts("sync.28333333").unwrap(),
        ("sync", 28_333_333)
    );
    assert_eq!(crate::occurrence_parts("a.b.7").unwrap(), ("a.b", 7));
    for bad in [
        "once-0123456789abcdef",
        "sync",
        "sync.",
        ".7",
        "sync.07",
        "sync.x",
        "a b.7",
    ] {
        assert_err!(crate::occurrence_parts(bad), Error::Invalid(_));
    }
}

// Claims

#[test]
fn claim_occurrence_reserves_the_current_slot_and_records_it_on_the_job() {
    let f = fixture();
    let row = granted_job(&f, "game-a", Missed::Skip);
    let slot = DurableState::slot_at(&row.schedule, NOW).unwrap();
    let invocation = f
        .state
        .claim_occurrence("game-a", &row, &slot, &request(&row, &slot), NOW)
        .unwrap();
    assert!(invocation.fresh);
    assert!(!invocation.completed);
    assert_eq!(invocation.occurrence, format!("sync.{}", NOW / PERIOD));
    let stored = job(&f.state, "game-a", "sync");
    assert_eq!(stored.last_slot, Some(slot.index));
    assert_eq!(
        stored.last_occurrence.as_deref(),
        Some(invocation.occurrence.as_str())
    );
    // The reservation is an ordinary invocation: the same request through
    // `begin` matches it instead of conflicting.
    let again = f
        .state
        .begin(
            "game-a",
            &invocation.occurrence,
            Some(&request(&row, &slot)),
            1,
        )
        .unwrap();
    assert!(!again.fresh);
    assert_eq!(again.token, invocation.token);
    assert_eq!(
        f.state
            .incomplete_occurrences(Some("game-a"))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn the_same_occurrence_claimed_twice_is_not_fresh_the_second_time() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let first = claim(&f.state, "game-a", "sync", NOW).unwrap();
    let second = claim(&f.state, "game-a", "sync", NOW + 30).unwrap();
    assert!(first.fresh);
    assert!(!second.fresh);
    assert_eq!(second.occurrence, first.occurrence);
    assert_eq!(second.token, first.token);
    assert_eq!(f.state.snapshot("game-a").unwrap().invocations.len(), 1);
    assert_eq!(
        job(&f.state, "game-a", "sync").last_slot,
        Some(NOW / PERIOD)
    );
}

#[test]
fn skip_policy_after_a_gap_claims_only_the_current_slot() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let first = claim(&f.state, "game-a", "sync", NOW).unwrap();
    finish(&f.state, &first, false).unwrap();
    let later = NOW + 5 * PERIOD;
    let caught_up = claim(&f.state, "game-a", "sync", later).unwrap();
    assert!(caught_up.fresh);
    assert_eq!(caught_up.occurrence, format!("sync.{}", later / PERIOD));
    // The slots in between are gone for good, not queued.
    let row = job(&f.state, "game-a", "sync");
    let missed = DurableState::slot_at(&row.schedule, NOW + 2 * PERIOD).unwrap();
    assert_err!(
        f.state
            .claim_occurrence("game-a", &row, &missed, &request(&row, &missed), later),
        Error::Conflict(_)
    );
    assert_eq!(f.state.snapshot("game-a").unwrap().invocations.len(), 2);
}

#[test]
fn coalesce_policy_after_a_gap_claims_exactly_one_catch_up() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Coalesce);
    let first = claim(&f.state, "game-a", "sync", NOW).unwrap();
    finish(&f.state, &first, false).unwrap();
    let later = NOW + 7 * PERIOD;
    let caught_up = claim(&f.state, "game-a", "sync", later).unwrap();
    assert!(caught_up.fresh);
    let once_more = claim(&f.state, "game-a", "sync", later + 1).unwrap();
    assert!(!once_more.fresh);
    finish(&f.state, &caught_up, false).unwrap();
    assert_eq!(
        job(&f.state, "game-a", "sync").next_due_unix,
        Some((later / PERIOD + 1) * PERIOD)
    );
    assert_eq!(f.state.snapshot("game-a").unwrap().invocations.len(), 2);
}

#[test]
fn clock_rollback_is_a_conflict_and_changes_nothing() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let current = claim(&f.state, "game-a", "sync", NOW).unwrap();
    let before = job(&f.state, "game-a", "sync");
    let used_before = f.state.snapshot("game-a").unwrap().grant.unwrap().used;
    assert_err!(
        claim(&f.state, "game-a", "sync", NOW - PERIOD),
        Error::Conflict(_)
    );
    assert_eq!(job(&f.state, "game-a", "sync"), before);
    let snapshot = f.state.snapshot("game-a").unwrap();
    assert_eq!(snapshot.grant.unwrap().used, used_before);
    assert_eq!(snapshot.invocations.len(), 1);
    assert_eq!(snapshot.invocations[0].occurrence, current.occurrence);
    // Once time passes the recorded slot the schedule moves on.
    assert!(
        claim(&f.state, "game-a", "sync", NOW + PERIOD)
            .unwrap()
            .fresh
    );
}

#[test]
fn claim_occurrence_refuses_a_request_or_slot_that_is_not_the_jobs() {
    let f = fixture();
    let row = granted_job(&f, "game-a", Missed::Skip);
    let slot = DurableState::slot_at(&row.schedule, NOW).unwrap();
    let mut extra = request(&row, &slot);
    extra["started"] = json!(NOW);
    let mut wrong_slot = request(&row, &slot);
    wrong_slot["slot"] = json!(slot.index + 1);
    let mut wrong_digest = request(&row, &slot);
    wrong_digest["declaration_digest"] = json!(DIGEST_B);
    for bad in [extra, wrong_slot, wrong_digest, json!(null), json!([])] {
        assert_err!(
            f.state.claim_occurrence("game-a", &row, &slot, &bad, NOW),
            Error::Invalid(_)
        );
    }
    let foreign = Slot {
        index: slot.index,
        start_unix: slot.start_unix + 1,
        end_unix: slot.end_unix,
    };
    assert_err!(
        f.state
            .claim_occurrence("game-a", &row, &foreign, &request(&row, &foreign), NOW),
        Error::Invalid(_)
    );
    assert_err!(
        f.state
            .claim_occurrence("game-b", &row, &slot, &request(&row, &slot), NOW),
        Error::Invalid(_)
    );
    assert_err!(
        f.state
            .claim_occurrence("game-a", &row, &slot, &request(&row, &slot), (1 << 53) + 1),
        Error::Invalid(_)
    );
    assert!(f.state.snapshot("game-a").unwrap().invocations.is_empty());
    assert_eq!(job(&f.state, "game-a", "sync").last_slot, None);
}

#[test]
fn claim_occurrence_denies_a_paused_disabled_or_background_less_job() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    f.state
        .set_job_paused("game-a", "sync", Some("reconcile_required"))
        .unwrap();
    assert_err!(claim(&f.state, "game-a", "sync", NOW), Error::Denied(_));
    f.state.resume_job("game-a", "sync").unwrap();
    f.state.set_job_enabled("game-a", "sync", false).unwrap();
    assert_err!(claim(&f.state, "game-a", "sync", NOW), Error::Denied(_));
    f.state.set_job_enabled("game-a", "sync", true).unwrap();
    let mut foreground = grant("game-a");
    foreground.allow_background = false;
    f.state.set_xite_grant(&foreground).unwrap();
    assert_err!(claim(&f.state, "game-a", "sync", NOW), Error::Denied(_));
    f.state.revoke_xite("game-a").unwrap();
    assert_err!(claim(&f.state, "game-a", "sync", NOW), Error::Denied(_));
    assert!(f.state.snapshot("game-a").unwrap().invocations.is_empty());
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    assert!(claim(&f.state, "game-a", "sync", NOW).unwrap().fresh);
}

#[test]
fn claim_occurrence_checks_grant_expiry_at_the_schedulers_now_not_the_clock() {
    let f = fixture();
    let mut expiring = grant("game-a");
    // Long past on the wall clock: a claim that read the clock would deny
    // every claim below, a claim at `now` denies only the one at or past it.
    expiring.expires_unix = Some(NOW + 10);
    f.state.set_xite_grant(&expiring).unwrap();
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert_eq!(f.state.due_jobs(NOW + 9).unwrap().len(), 1);
    let claimed = claim(&f.state, "game-a", "sync", NOW + 9).unwrap();
    assert!(claimed.fresh, "due at NOW + 9 is claimable at NOW + 9");
    f.state
        .set_job_next_due("game-a", "sync", Some(NOW + PERIOD))
        .unwrap();
    assert!(f.state.due_jobs(NOW + PERIOD).unwrap().is_empty());
    assert_err!(
        claim(&f.state, "game-a", "sync", NOW + PERIOD),
        Error::Denied(_)
    );
    assert_eq!(
        f.state.snapshot("game-a").unwrap().invocations.len(),
        1,
        "an expired claim reserves nothing"
    );
    assert_eq!(
        job(&f.state, "game-a", "sync").last_slot,
        Some(NOW / PERIOD),
        "an expired claim records no slot"
    );
    // The boundary is the grant's: expiry at `expires_unix` itself.
    let mut boundary = grant("game-b");
    boundary.expires_unix = Some(NOW + 10);
    f.state.set_xite_grant(&boundary).unwrap();
    f.state
        .set_jobs(
            "game-b",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert_err!(
        claim(&f.state, "game-b", "sync", NOW + 10),
        Error::Denied(_)
    );
    assert!(claim(&f.state, "game-b", "sync", NOW + 9).unwrap().fresh);
}

#[test]
fn concurrent_claims_of_one_slot_start_it_exactly_once() {
    let f = fixture();
    let row = granted_job(&f, "game-a", Missed::Skip);
    let slot = DurableState::slot_at(&row.schedule, NOW).unwrap();
    let outcomes = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let db_path = f.db_path.clone();
                let row = row.clone();
                scope.spawn(move || {
                    let state = DurableState::open(&db_path).unwrap();
                    state.claim_occurrence("game-a", &row, &slot, &request(&row, &slot), NOW)
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>()
    });
    let occurrence = DurableState::occurrence_id("sync", &slot);
    let mut fresh = 0;
    let mut token = None;
    for outcome in outcomes {
        match outcome {
            Ok(invocation) => {
                assert_eq!(invocation.occurrence, occurrence);
                assert!(!invocation.completed);
                assert_eq!(
                    *token.get_or_insert(invocation.token.clone()),
                    invocation.token
                );
                if invocation.fresh {
                    fresh += 1;
                }
            }
            Err(Error::Conflict(_)) => {}
            Err(error) => panic!("unexpected error: {error:?}"),
        }
    }
    assert_eq!(fresh, 1, "one logical occurrence starts once");
    let rows = f.state.snapshot("game-a").unwrap().invocations;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].occurrence, occurrence);
    let stored = job(&f.state, "game-a", "sync");
    assert_eq!(stored.last_slot, Some(slot.index));
    assert_eq!(stored.last_occurrence.as_deref(), Some(occurrence.as_str()));
    assert_eq!(f.state.incomplete_occurrences(None).unwrap().len(), 1);
}

#[test]
fn claim_occurrence_refuses_a_stale_job_row() {
    let f = fixture();
    let stale = granted_job(&f, "game-a", Missed::Skip);
    f.state
        .set_jobs(
            "game-a",
            DIGEST_B,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    let slot = DurableState::slot_at(&stale.schedule, NOW).unwrap();
    assert_err!(
        f.state
            .claim_occurrence("game-a", &stale, &slot, &request(&stale, &slot), NOW),
        Error::Conflict(_)
    );
    f.state.set_jobs("game-a", DIGEST_B, &[], NOW).unwrap();
    let current = {
        let mut row = stale.clone();
        row.declaration_digest = DIGEST_B.to_owned();
        row
    };
    assert_err!(
        f.state
            .claim_occurrence("game-a", &current, &slot, &request(&current, &slot), NOW),
        Error::Conflict(_)
    );
}

// Finishing and idempotency

#[test]
fn finish_occurrence_commits_the_result_and_moves_the_schedule_on() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    let next = (NOW / PERIOD + 1) * PERIOD;
    f.state
        .finish_occurrence(
            &invocation,
            &json!({"status": "ok", "value": 42}),
            Some(next),
            false,
        )
        .unwrap();
    let rows = f.state.snapshot("game-a").unwrap().invocations;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, InvocationStatus::Completed);
    assert_eq!(rows[0].response, Some(json!({"status": "ok", "value": 42})));
    let row = job(&f.state, "game-a", "sync");
    assert_eq!(row.failures, 0);
    assert_eq!(row.next_due_unix, Some(next));
    assert!(f.state.incomplete_occurrences(None).unwrap().is_empty());
    // The completed occurrence comes back as such on a later claim.
    let replay = claim(&f.state, "game-a", "sync", NOW + 1).unwrap();
    assert!(!replay.fresh);
    assert!(replay.completed);
    assert_eq!(replay.response, Some(json!({"status": "ok", "value": 42})));
}

#[test]
fn finish_occurrence_counts_failures_and_a_success_resets_them() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    for n in 0..3u64 {
        let invocation = claim(&f.state, "game-a", "sync", NOW + n * PERIOD).unwrap();
        f.state
            .finish_occurrence(
                &invocation,
                &json!({"status": "error"}),
                Some(NOW + (n + 1) * PERIOD + 30),
                true,
            )
            .unwrap();
        let row = job(&f.state, "game-a", "sync");
        assert_eq!(row.failures, n as u32 + 1);
        assert_eq!(row.next_due_unix, Some(NOW + (n + 1) * PERIOD + 30));
    }
    let invocation = claim(&f.state, "game-a", "sync", NOW + 3 * PERIOD).unwrap();
    finish(&f.state, &invocation, false).unwrap();
    assert_eq!(job(&f.state, "game-a", "sync").failures, 0);
}

#[test]
fn finishing_the_same_occurrence_twice_with_the_same_result_is_idempotent() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    f.state
        .finish_occurrence(
            &invocation,
            &json!({"status": "error"}),
            Some(NOW + 90),
            true,
        )
        .unwrap();
    f.state
        .finish_occurrence(
            &invocation,
            &json!({"status": "error"}),
            Some(NOW + 500),
            true,
        )
        .unwrap();
    let row = job(&f.state, "game-a", "sync");
    assert_eq!(row.failures, 1, "a replay counts nothing twice");
    assert_eq!(row.next_due_unix, Some(NOW + 90), "a replay moves nothing");
    assert_err!(
        f.state
            .finish_occurrence(&invocation, &json!({"status": "ok"}), Some(NOW + 90), false),
        Error::Conflict(_)
    );
    assert_eq!(job(&f.state, "game-a", "sync").failures, 1);
}

#[test]
fn finish_occurrence_refuses_a_result_that_is_not_canonical_json() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    assert_err!(
        f.state.finish_occurrence(
            &invocation,
            &json!({"supervisor_elapsed_ms": 12.5}),
            None,
            false
        ),
        Error::Invalid(_)
    );
    assert_err!(
        f.state
            .finish_occurrence(&invocation, &json!({}), Some((1 << 53) + 1), false),
        Error::Invalid(_)
    );
    let mut once = invocation.clone();
    once.occurrence = "once-0123456789abcdef".to_owned();
    assert_err!(
        f.state.finish_occurrence(&once, &json!({}), None, false),
        Error::Invalid(_)
    );
    let mut forged = invocation.clone();
    forged.token = "0".repeat(32);
    assert_err!(
        f.state.finish_occurrence(&forged, &json!({}), None, false),
        Error::Conflict(_)
    );
    assert_eq!(
        invocation_status(&f.state, "game-a", &invocation.occurrence),
        InvocationStatus::Running
    );
    assert_eq!(job(&f.state, "game-a", "sync").failures, 0);
}

#[test]
fn finish_occurrence_for_a_vanished_job_still_completes_the_reservation() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    f.state.set_jobs("game-a", DIGEST_A, &[], NOW + 1).unwrap();
    finish(&f.state, &invocation, false).unwrap();
    assert_eq!(
        invocation_status(&f.state, "game-a", &invocation.occurrence),
        InvocationStatus::Completed
    );
    assert!(f.state.jobs("game-a").unwrap().is_empty());
    // Re-registered under the same name, the slot it ran cannot run again.
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW + 2,
        )
        .unwrap();
    let again = claim(&f.state, "game-a", "sync", NOW + 2).unwrap();
    assert!(!again.fresh);
    assert!(again.completed);
}

#[test]
fn finish_occurrence_keeps_the_next_due_of_a_job_re_registered_with_a_new_period() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let running = claim(&f.state, "game-a", "sync", NOW).unwrap();
    // The publisher changes the cadence while the occurrence runs.
    f.state
        .set_jobs(
            "game-a",
            DIGEST_B,
            &[spec("sync", 3600, Missed::Skip)],
            NOW + 5,
        )
        .unwrap();
    let registered = (NOW / 3600) * 3600;
    assert_eq!(
        job(&f.state, "game-a", "sync").next_due_unix,
        Some(registered)
    );
    finish(&f.state, &running, true).unwrap();
    assert_eq!(
        invocation_status(&f.state, "game-a", &running.occurrence),
        InvocationStatus::Completed
    );
    let row = job(&f.state, "game-a", "sync");
    assert_eq!(
        row.next_due_unix,
        Some(registered),
        "the old cadence's next due does not clobber the fresh registration"
    );
    assert_eq!(row.failures, 1, "the failure still counts");
    assert_eq!(row.last_slot, None);
    assert_eq!(row.last_occurrence, None);
    // Re-registered under the same period, the row still names the
    // occurrence and the finish moves the schedule on as usual.
    let second = claim(&f.state, "game-a", "sync", NOW + 5).unwrap();
    assert!(second.fresh);
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", 3600, Missed::Skip)],
            NOW + 6,
        )
        .unwrap();
    f.state
        .finish_occurrence(
            &second,
            &json!({"status": "ok"}),
            Some(registered + 3600),
            false,
        )
        .unwrap();
    let row = job(&f.state, "game-a", "sync");
    assert_eq!(row.next_due_unix, Some(registered + 3600));
    assert_eq!(row.failures, 0);
}

// Reopen

#[test]
fn a_completed_occurrence_stays_completed_and_unclaimable_after_reopen() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let invocation = claim(&f.state, "game-a", "sync", NOW).unwrap();
    finish(&f.state, &invocation, false).unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    let again = claim(&reopened, "game-a", "sync", NOW + 10).unwrap();
    assert!(!again.fresh);
    assert!(again.completed);
    assert_eq!(again.response, Some(json!({"status": "ok"})));
    assert_eq!(
        invocation_status(&reopened, "game-a", &invocation.occurrence),
        InvocationStatus::Completed
    );
    let row = job(&reopened, "game-a", "sync");
    assert_eq!(row.last_slot, Some(NOW / PERIOD));
    assert_eq!(row.next_due_unix, Some((NOW / PERIOD + 1) * PERIOD));
}

#[test]
fn a_slot_never_repeats_across_a_reopen() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let running = claim(&f.state, "game-a", "sync", NOW).unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    let again = claim(&reopened, "game-a", "sync", NOW + 10).unwrap();
    assert!(
        !again.fresh,
        "a restart does not start the slot a second time"
    );
    assert!(!again.completed);
    assert_eq!(again.token, running.token);
    assert_err!(
        claim(&reopened, "game-a", "sync", NOW - PERIOD),
        Error::Conflict(_)
    );
}

// Recovery

#[test]
fn incomplete_occurrences_lists_reserved_not_committed_ones_only() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    granted_job(&f, "game-b", Missed::Skip);
    let open = claim(&f.state, "game-a", "sync", NOW).unwrap();
    let done = claim(&f.state, "game-a", "sync", NOW + PERIOD).unwrap();
    finish(&f.state, &done, false).unwrap();
    let other = claim(&f.state, "game-b", "sync", NOW).unwrap();
    f.state
        .begin("game-b", "once-0123456789abcdef", None, 1)
        .unwrap();
    let all = f.state.incomplete_occurrences(None).unwrap();
    assert_eq!(
        all.iter()
            .map(|row| (row.xite.as_str(), row.occurrence.as_str()))
            .collect::<Vec<_>>(),
        [
            ("game-a", open.occurrence.as_str()),
            ("game-b", "once-0123456789abcdef"),
            ("game-b", other.occurrence.as_str()),
        ]
    );
    assert!(all
        .iter()
        .all(|row| row.status == InvocationStatus::Running && row.response.is_none()));
    let mine = f.state.incomplete_occurrences(Some("game-a")).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].token, open.token);
    assert!(f
        .state
        .incomplete_occurrences(Some("game-c"))
        .unwrap()
        .is_empty());
    assert_err!(
        f.state.incomplete_occurrences(Some("a b")),
        Error::Invalid(_)
    );
    // Recovery retries under the same identity with a rotated token, and the
    // listing then still shows it until it is finished.
    let retried = f.state.recover(&open).unwrap();
    assert_ne!(retried.token, open.token);
    assert_eq!(
        f.state
            .incomplete_occurrences(Some("game-a"))
            .unwrap()
            .len(),
        1
    );
    f.state
        .finish_occurrence(
            &retried,
            &json!({"status": "abandoned"}),
            Some(NOW + 2 * PERIOD),
            false,
        )
        .unwrap();
    assert!(f
        .state
        .incomplete_occurrences(Some("game-a"))
        .unwrap()
        .is_empty());
    assert_err!(finish(&f.state, &open, false), Error::Conflict(_));
}

// Daily budget

#[test]
fn daily_budget_counts_and_refuses_past_the_limit() {
    let f = fixture();
    assert_eq!(f.state.daily_runs("game-a", NOW).unwrap(), 0);
    for expected in 1..=3 {
        f.state
            .reserve_daily_run("game-a", NOW + expected, 3)
            .unwrap();
        assert_eq!(f.state.daily_runs("game-a", NOW).unwrap(), expected as u32);
    }
    assert_err!(
        f.state.reserve_daily_run("game-a", NOW + 10, 3),
        Error::BudgetExceeded(_)
    );
    assert_eq!(f.state.daily_runs("game-a", NOW).unwrap(), 3);
    assert_err!(
        f.state.reserve_daily_run("game-b", NOW, 0),
        Error::BudgetExceeded(_)
    );
    assert_eq!(f.state.daily_runs("game-b", NOW).unwrap(), 0);
    assert_err!(f.state.reserve_daily_run("a b", NOW, 3), Error::Invalid(_));
    assert_err!(
        f.state.daily_runs("game-a", (1 << 53) + 1),
        Error::Invalid(_)
    );
}

#[test]
fn daily_budget_survives_a_reopen() {
    let f = fixture();
    f.state.reserve_daily_run("game-a", NOW, 2).unwrap();
    f.state.reserve_daily_run("game-a", NOW + 1, 2).unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    assert_eq!(reopened.daily_runs("game-a", NOW + 2).unwrap(), 2);
    assert_err!(
        reopened.reserve_daily_run("game-a", NOW + 2, 2),
        Error::BudgetExceeded(_)
    );
}

#[test]
fn daily_budget_resets_on_the_next_utc_day() {
    let f = fixture();
    let day_end = (NOW / SECONDS_PER_DAY + 1) * SECONDS_PER_DAY;
    f.state.reserve_daily_run("game-a", day_end - 1, 1).unwrap();
    assert_err!(
        f.state.reserve_daily_run("game-a", day_end - 1, 1),
        Error::BudgetExceeded(_)
    );
    assert_eq!(f.state.daily_runs("game-a", day_end).unwrap(), 0);
    f.state.reserve_daily_run("game-a", day_end, 1).unwrap();
    assert_eq!(f.state.daily_runs("game-a", day_end).unwrap(), 1);
    assert_eq!(
        f.state
            .daily_runs("game-a", day_end + SECONDS_PER_DAY - 1)
            .unwrap(),
        1
    );
    // Yesterday's count is kept: a reservation on a newer day collects only
    // days older than the retention window.
    assert_eq!(f.state.daily_runs("game-a", day_end - 1).unwrap(), 1);
}

#[test]
fn daily_budget_rolled_back_into_a_spent_day_finds_that_days_count() {
    let f = fixture();
    let day_start = (NOW / SECONDS_PER_DAY) * SECONDS_PER_DAY;
    let next_day = day_start + SECONDS_PER_DAY;
    f.state.reserve_daily_run("game-a", NOW, 2).unwrap();
    f.state.reserve_daily_run("game-a", NOW + 1, 2).unwrap();
    f.state.reserve_daily_run("game-a", next_day, 2).unwrap();
    // The clock rolls back into the spent day.
    assert_eq!(f.state.daily_runs("game-a", NOW).unwrap(), 2);
    assert_err!(
        f.state.reserve_daily_run("game-a", NOW + 2, 2),
        Error::BudgetExceeded(_)
    );
    // And from the far edge of the window, where the count is still there.
    let edge = day_start + DAILY_RUN_RETENTION_DAYS * SECONDS_PER_DAY;
    f.state.reserve_daily_run("game-a", edge, 2).unwrap();
    assert_eq!(f.state.daily_runs("game-a", next_day).unwrap(), 1);
    assert_eq!(f.state.daily_runs("game-a", NOW).unwrap(), 2);
    // One day further collects the oldest day and nothing newer.
    f.state
        .reserve_daily_run("game-a", edge + SECONDS_PER_DAY, 2)
        .unwrap();
    assert_eq!(f.state.daily_runs("game-a", NOW).unwrap(), 0);
    assert_eq!(f.state.daily_runs("game-a", next_day).unwrap(), 1);
    assert_eq!(f.state.daily_runs("game-a", edge).unwrap(), 1);
    // Another xite's rows are not the collector's business.
    f.state.reserve_daily_run("game-b", NOW, 1).unwrap();
    f.state
        .reserve_daily_run("game-a", edge + 2 * SECONDS_PER_DAY, 2)
        .unwrap();
    assert_eq!(f.state.daily_runs("game-b", NOW).unwrap(), 1);
}

#[test]
fn daily_budget_is_counted_per_xite() {
    let f = fixture();
    f.state.reserve_daily_run("game-a", NOW, 1).unwrap();
    f.state.reserve_daily_run("game-b", NOW, 1).unwrap();
    assert_err!(
        f.state.reserve_daily_run("game-a", NOW, 1),
        Error::BudgetExceeded(_)
    );
    assert_eq!(f.state.daily_runs("game-a", NOW).unwrap(), 1);
    assert_eq!(f.state.daily_runs("game-b", NOW).unwrap(), 1);
}

// Retention, abandonment and paused listings

/// Claim and finish `count` consecutive slots of `name`, starting at the
/// slot `start` falls in.
fn run_slots(state: &DurableState, xite: &str, name: &str, start: u64, period: u64, count: u64) {
    for step in 0..count {
        let invocation = claim(state, xite, name, start + step * period).unwrap();
        assert!(invocation.fresh);
        let next = start + (step + 1) * period;
        state
            .finish_occurrence(&invocation, &json!({"status": "ok"}), Some(next), false)
            .unwrap();
    }
}

fn occurrences_of(state: &DurableState, xite: &str, name: &str) -> Vec<String> {
    state
        .snapshot(xite)
        .unwrap()
        .invocations
        .into_iter()
        .filter(|row| crate::occurrence_parts(&row.occurrence).is_ok_and(|(job, _)| job == name))
        .map(|row| row.occurrence)
        .collect()
}

#[test]
fn a_job_keeps_only_its_newest_completed_occurrences_so_it_never_reaches_the_row_limit() {
    let f = fixture();
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    // `a.b` is a job of its own, not occurrences of `a`: trimming one never
    // touches the other.
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[
                spec("a", PERIOD, Missed::Skip),
                spec("a.b", PERIOD, Missed::Skip),
            ],
            NOW,
        )
        .unwrap();
    let runs = RETAINED_OCCURRENCES_PER_JOB as u64 + 36;
    run_slots(&f.state, "game-a", "a", NOW, PERIOD, runs);
    run_slots(&f.state, "game-a", "a.b", NOW, PERIOD, 3);
    let kept = occurrences_of(&f.state, "game-a", "a");
    assert_eq!(kept.len(), RETAINED_OCCURRENCES_PER_JOB);
    assert_eq!(occurrences_of(&f.state, "game-a", "a.b").len(), 3);
    assert_eq!(
        f.state.retained_occurrences("game-a").unwrap(),
        RETAINED_OCCURRENCES_PER_JOB as u64 + 3
    );
    // The newest are the ones kept: the last slot run is still there and
    // still not claimable as fresh, the first one is gone.
    let first = NOW / PERIOD;
    let last = first + runs - 1;
    assert!(kept.contains(&format!("a.{last}")));
    assert!(!kept.contains(&format!("a.{first}")));
    let again = claim(&f.state, "game-a", "a", NOW + (runs - 1) * PERIOD).unwrap();
    assert!(!again.fresh && again.completed);
    // A claim trims to one fewer first, so with the new reservation the job
    // still holds the bound in all.
    let next = claim(&f.state, "game-a", "a", NOW + runs * PERIOD).unwrap();
    assert!(next.fresh);
    assert_eq!(
        occurrences_of(&f.state, "game-a", "a").len(),
        RETAINED_OCCURRENCES_PER_JOB
    );
    // The bound times the most jobs a xite may register fits the row limit.
    assert!((RETAINED_OCCURRENCES_PER_JOB * MAX_JOBS) as u64 <= crate::MAX_ROWS);
}

#[test]
fn trimming_after_a_period_change_keeps_the_occurrence_just_completed_under_the_new_numbering() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    // A full history under a one-minute period: high slot indexes.
    run_slots(
        &f.state,
        "game-a",
        "sync",
        NOW,
        PERIOD,
        RETAINED_OCCURRENCES_PER_JOB as u64,
    );
    // Re-registered hourly: the new indexes are sixty times smaller than
    // every one in the history, yet the slot it just ran is the newest.
    let later = NOW + RETAINED_OCCURRENCES_PER_JOB as u64 * PERIOD;
    f.state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", 3600, Missed::Skip)],
            later,
        )
        .unwrap();
    let hourly = claim(&f.state, "game-a", "sync", later).unwrap();
    assert!(hourly.fresh);
    f.state
        .finish_occurrence(&hourly, &json!({"status": "ok"}), Some(later + 3600), false)
        .unwrap();
    assert!(occurrences_of(&f.state, "game-a", "sync").contains(&hourly.occurrence));
    let again = claim(&f.state, "game-a", "sync", later).unwrap();
    assert!(!again.fresh, "the slot just run must not run again");
    assert!(again.completed);
}

#[test]
fn abandon_closes_a_reservation_whose_grant_was_revoked_and_granted_again() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    let running = claim(&f.state, "game-a", "sync", NOW).unwrap();
    // Revoked mid-run, then granted again: the generation moved twice, so
    // every fenced call refuses the reservation for good.
    f.state.revoke_xite("game-a").unwrap();
    f.state.set_xite_grant(&grant("game-a")).unwrap();
    assert_err!(finish(&f.state, &running, false), Error::Denied(_));
    assert_err!(f.state.recover(&running), Error::Denied(_));
    // Another token cannot close it.
    let mut stale = running.clone();
    stale.token = "0".repeat(running.token.len());
    assert_err!(f.state.abandon(&stale, "x"), Error::Conflict(_));
    assert_err!(f.state.abandon(&running, "line\nbreak"), Error::Invalid(_));
    // The host can.
    f.state
        .abandon(&running, "grant revoked while the occurrence ran")
        .unwrap();
    assert!(f
        .state
        .incomplete_occurrences(Some("game-a"))
        .unwrap()
        .is_empty());
    let stored = f
        .state
        .snapshot("game-a")
        .unwrap()
        .invocations
        .into_iter()
        .find(|row| row.occurrence == running.occurrence)
        .unwrap();
    assert_eq!(stored.status, InvocationStatus::Completed);
    assert_eq!(
        stored.response,
        Some(json!({
            "status": crate::ABANDONED,
            "value": null,
            "error": "grant revoked while the occurrence ran",
            "elapsed_ms": 0,
            "occurrence": running.occurrence,
        }))
    );
    // Closing twice is harmless, and the slot stays claimed: a later claim
    // of it finds the closed reservation.
    f.state.abandon(&running, "again").unwrap();
    let again = claim(&f.state, "game-a", "sync", NOW).unwrap();
    assert!(!again.fresh && again.completed);
    // Nothing else moved: the job keeps its schedule and its failures.
    let row = job(&f.state, "game-a", "sync");
    assert_eq!(row.failures, 0);
    assert_eq!(
        row.last_occurrence.as_deref(),
        Some(running.occurrence.as_str())
    );
    // An unknown occurrence is a conflict, not a new row.
    let mut unknown = running;
    unknown.occurrence = "sync.1".into();
    assert_err!(f.state.abandon(&unknown, "x"), Error::Conflict(_));
}

#[test]
fn paused_jobs_lists_the_paused_jobs_of_live_background_grants_only() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    granted_job(&f, "game-b", Missed::Skip);
    assert!(f.state.paused_jobs(NOW).unwrap().is_empty());
    f.state
        .set_job_paused("game-a", "sync", Some("declaration_unavailable"))
        .unwrap();
    f.state
        .set_job_paused("game-b", "sync", Some("user"))
        .unwrap();
    let paused = f.state.paused_jobs(NOW).unwrap();
    assert_eq!(
        paused
            .iter()
            .map(|row| (row.xite.as_str(), row.paused_reason.as_deref()))
            .collect::<Vec<_>>(),
        [
            ("game-a", Some("declaration_unavailable")),
            ("game-b", Some("user"))
        ]
    );
    // A revoked grant or a disabled job is not waiting on its pause alone.
    f.state.revoke_xite("game-b").unwrap();
    f.state.set_job_enabled("game-a", "sync", false).unwrap();
    assert!(f.state.paused_jobs(NOW).unwrap().is_empty());
}

// Pause and enable

#[test]
fn set_job_paused_and_enabled_refuse_unknown_jobs_and_bad_reasons() {
    let f = fixture();
    granted_job(&f, "game-a", Missed::Skip);
    assert_err!(
        f.state.set_job_paused("game-a", "gone", Some("x")),
        Error::Conflict(_)
    );
    assert_err!(
        f.state.set_job_enabled("game-b", "sync", false),
        Error::Conflict(_)
    );
    assert_err!(
        f.state.set_job_paused("game-a", "sync", Some("")),
        Error::Invalid(_)
    );
    assert_err!(
        f.state
            .set_job_paused("game-a", "sync", Some("line\nbreak")),
        Error::Invalid(_)
    );
    assert_err!(
        f.state
            .set_job_paused("game-a", "sync", Some(&"r".repeat(257))),
        Error::Invalid(_)
    );
    assert_err!(
        f.state.set_job_paused("game-a", "a b", None),
        Error::Invalid(_)
    );
    let row = job(&f.state, "game-a", "sync");
    assert!(row.enabled);
    assert_eq!(row.paused_reason, None);
    f.state
        .set_job_paused("game-a", "sync", Some("unsupported: streams.presence"))
        .unwrap();
    assert_eq!(
        job(&f.state, "game-a", "sync").paused_reason.as_deref(),
        Some("unsupported: streams.presence")
    );
}

// Migration

/// A database exactly as a version 2 build left it, with a policy row, a
/// xite grant, a reservation, a run and a checkpoint.
fn version_two_database(db_path: &std::path::Path) {
    let conn = connect(db_path).unwrap();
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    conn.execute_batch(SCHEMA).unwrap();
    conn.execute_batch(crate::xite::SCHEMA_V2).unwrap();
    conn.execute(
        "INSERT INTO grants (xite, enabled, generation, limits_generation, \
         schema_generation, budget_limit, used, publication_prefix) \
         VALUES ('game-a', 1, 4, 2, 1, 1000000000, 3, NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO xite_grants (xite, publisher, enabled, capabilities, runtime_profiles, \
         limits, allow_run_once, allow_background, created_unix, expires_unix, label) \
         VALUES ('game-a', '1PublisherAddressXXXXXXXXXXXXXXXXX', 1, '[\"workspace.read\"]', \
         '[\"wasm-core-v1\"]', ?1, 1, 1, ?2, NULL, 'bradley@laptop')",
        rusqlite::params![
            serde_json::to_string(&Limits::default()).unwrap(),
            NOW - 1000
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO invocations (xite, occurrence, token, generation, schema_generation, \
         request_digest, cost, status, response, commit_digest) \
         VALUES ('game-a', 'once-0123456789abcdef', '00112233445566778899aabbccddeeff', 4, 1, \
         ?1, 1, 'running', NULL, NULL)",
        rusqlite::params![DIGEST_A],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO runs (xite, started_unix, finished_unix, program, declaration_digest, \
         artifact_sha256, input_digest, status, message, cpu_seconds, peak_rss) \
         VALUES ('game-a', 1, 2, 'main', ?1, ?2, ?1, 'ok', NULL, 0.25, 4096)",
        rusqlite::params![DIGEST_A, DIGEST_B],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO checkpoints (xite, version, value) VALUES ('game-a', 2, '{\"round\":2}')",
        [],
    )
    .unwrap();
    conn.pragma_update(None, "user_version", 2).unwrap();
}

#[test]
fn database_written_by_the_milestone_two_schema_migrates_in_place() {
    let temp = tempfile::Builder::new()
        .prefix("evx-jobs-migrate-")
        .tempdir()
        .unwrap();
    let db_path = temp.path().join("v2.sqlite");
    version_two_database(&db_path);
    let state = DurableState::open(&db_path).unwrap();
    assert_eq!(state.schema_version().unwrap(), SCHEMA_VERSION);
    let (stored, generations) = state.xite_grant("game-a").unwrap().unwrap();
    assert_eq!(stored, grant("game-a"));
    assert_eq!(
        (generations.generation, generations.limits_generation),
        (4, 2)
    );
    assert_eq!(state.snapshot("game-a").unwrap().grant.unwrap().used, 3);
    assert_eq!(state.runs("game-a").unwrap().len(), 1);
    assert_eq!(state.read_state("game-a").unwrap().version, 2);
    let incomplete = state.incomplete_occurrences(None).unwrap();
    assert_eq!(incomplete.len(), 1);
    assert_eq!(incomplete[0].occurrence, "once-0123456789abcdef");
    // The version 2 run row reads back as the run-once it was.
    let old_run = &state.runs("game-a").unwrap()[0];
    assert_eq!(
        (old_run.trigger.as_str(), old_run.occurrence.as_deref()),
        ("once", None)
    );
    assert!(state.jobs("game-a").unwrap().is_empty());
    assert!(state.due_jobs(NOW).unwrap().is_empty());
    assert_eq!(state.daily_runs("game-a", NOW).unwrap(), 0);
    state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert_eq!(state.due_jobs(NOW).unwrap().len(), 1);
    let claimed = claim(&state, "game-a", "sync", NOW).unwrap();
    assert!(claimed.fresh);
    assert_eq!(claimed.generation, 4);
    assert_eq!(state.snapshot("game-a").unwrap().grant.unwrap().used, 4);
    state.reserve_daily_run("game-a", NOW, 288).unwrap();
    DurableState::open(&db_path).unwrap();
    assert_eq!(state.schema_version().unwrap(), SCHEMA_VERSION);
}

#[test]
fn database_written_before_versions_were_recorded_migrates_to_version_three() {
    let temp = tempfile::Builder::new()
        .prefix("evx-jobs-migrate-")
        .tempdir()
        .unwrap();
    let db_path = temp.path().join("v0.sqlite");
    {
        let conn = connect(&db_path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn.execute(
            "INSERT INTO grants (xite, enabled, generation, limits_generation, \
             schema_generation, budget_limit, used, publication_prefix) \
             VALUES ('game-a', 1, 4, 2, 1, 20, 3, 'users/a')",
            [],
        )
        .unwrap();
        let version: u32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 0);
    }
    let state = DurableState::open(&db_path).unwrap();
    assert_eq!(state.schema_version().unwrap(), SCHEMA_VERSION);
    let policy = state.snapshot("game-a").unwrap().grant.unwrap();
    assert_eq!((policy.generation, policy.used), (4, 3));
    assert_eq!(policy.publication_prefix.as_deref(), Some("users/a"));
    assert!(state.jobs("game-a").unwrap().is_empty());
    assert!(state.incomplete_occurrences(None).unwrap().is_empty());
    assert_eq!(state.daily_runs("game-a", NOW).unwrap(), 0);
    // Jobs need the Milestone 2 consent row, which the old file lacks.
    state
        .set_jobs(
            "game-a",
            DIGEST_A,
            &[spec("sync", PERIOD, Missed::Skip)],
            NOW,
        )
        .unwrap();
    assert!(state.due_jobs(NOW).unwrap().is_empty());
    assert_err!(claim(&state, "game-a", "sync", NOW), Error::Denied(_));
    state.set_xite_grant(&grant("game-a")).unwrap();
    assert_eq!(state.due_jobs(NOW).unwrap().len(), 1);
    assert!(claim(&state, "game-a", "sync", NOW).unwrap().fresh);
}

#[test]
fn guarded_resume_rejects_later_same_value_controls_from_another_connection() {
    let f = fixture();
    for xite in ["game-a", "game-b"] {
        f.state.set_jobs(xite, DIGEST_A, &[spec("sync", PERIOD, Missed::Skip)], NOW).unwrap();
    }
    for reason in ["user", "reconcile_required"] {
        f.state.set_job_paused("game-a", "sync", Some(reason)).unwrap();
        let revision = f.state.job_management_revision("game-a").unwrap();
        let other = DurableState::open(&f.db_path).unwrap();
        other.set_job_paused("game-a", "sync", Some(reason)).unwrap();
        assert!(f.state.resume_job_at_revision("game-a", "sync", revision).is_err());
        assert!(f.state.jobs("game-a").unwrap()[0].paused_reason.is_some());
        assert_eq!(f.state.job_management_revision("game-b").unwrap(), 0);
        let current = other.job_management_revision("game-a").unwrap();
        other.resume_job_at_revision("game-a", "sync", current).unwrap();
    }
    let revision = f.state.job_management_revision("game-a").unwrap();
    f.state.set_job_enabled("game-a", "sync", false).unwrap();
    assert!(f.state.resume_job_at_revision("game-a", "sync", revision).is_err());
    let current = f.state.job_management_revision("game-a").unwrap();
    f.state.set_jobs("game-a", DIGEST_A, &[], NOW + 1).unwrap();
    f.state.set_jobs("game-a", DIGEST_B, &[spec("sync", PERIOD, Missed::Skip)], NOW + 2).unwrap();
    assert_eq!(f.state.job_management_revision("game-a").unwrap(), current);
    assert!(!f.state.jobs("game-a").unwrap()[0].enabled);
}

#[test]
fn management_revision_migrates_and_survives_reopen_without_changing_controls() {
    let f = fixture();
    f.state.set_jobs("game-a", DIGEST_A, &[spec("sync", PERIOD, Missed::Skip)], NOW).unwrap();
    f.state.set_job_paused("game-a", "sync", Some("user")).unwrap();
    let before = f.state.jobs("game-a").unwrap();
    let conn = connect(&f.db_path).unwrap();
    conn.execute_batch("DROP TABLE job_management_revisions; PRAGMA user_version=8;").unwrap();
    drop(conn);
    let migrated = DurableState::open(&f.db_path).unwrap();
    assert_eq!(migrated.schema_version().unwrap(), SCHEMA_VERSION);
    assert_eq!(migrated.job_management_revision("game-a").unwrap(), 0);
    assert_eq!(migrated.jobs("game-a").unwrap(), before);
    migrated.set_job_paused("game-a", "sync", Some("user")).unwrap();
    let reopened = DurableState::open(&f.db_path).unwrap();
    assert_eq!(reopened.job_management_revision("game-a").unwrap(), 1);
    assert!(reopened.resume_job_at_revision("game-a", "sync", 0).is_err());
    assert_eq!(reopened.jobs("game-a").unwrap(), before);
}

#[test]
fn management_revision_exhaustion_rolls_back_control_changes() {
    let f = fixture();
    f.state.set_jobs("game-a", DIGEST_A, &[spec("sync", PERIOD, Missed::Skip)], NOW).unwrap();
    f.state.set_job_paused("game-a", "sync", Some("user")).unwrap();
    let conn = connect(&f.db_path).unwrap();
    conn.execute("UPDATE job_management_revisions SET revision=?1 WHERE xite='game-a'", [crate::MAX_LIMIT]).unwrap();
    drop(conn);
    let before = f.state.jobs("game-a").unwrap();
    assert!(f.state.set_job_enabled("game-a", "sync", false).is_err());
    assert!(f.state.resume_job_at_revision("game-a", "sync", crate::MAX_LIMIT).is_err());
    assert_eq!(f.state.jobs("game-a").unwrap(), before);
    assert_eq!(f.state.job_management_revision("game-a").unwrap(), crate::MAX_LIMIT);
}

#[test]
fn activity_jobs_include_due_and_future_and_exclude_expired_or_paused() {
    let f = fixture();
    for xite in ["due", "future", "paused", "expiring", "revoked"] {
        let mut policy = grant(xite);
        if xite == "expiring" { policy.expires_unix = Some(NOW + 1); }
        f.state.set_xite_grant(&policy).unwrap();
        f.state.set_jobs(xite, DIGEST_A, &[spec("sync", PERIOD, Missed::Coalesce)], NOW).unwrap();
    }
    f.state.set_job_paused("paused", "sync", Some("user")).unwrap();
    f.state.revoke_xite("revoked").unwrap();
    f.state.set_job_next_due("due", "sync", Some(NOW - 1)).unwrap();
    f.state.set_job_next_due("future", "sync", Some(NOW + 10)).unwrap();
    f.state.set_job_next_due("expiring", "sync", Some(NOW + 10)).unwrap();
    let listed = f.state.activity_jobs(None, NOW).unwrap();
    let names: Vec<_> = listed.iter().map(|job| job.xite.as_str()).collect();
    assert_eq!(names, ["due", "future"]);
    assert_eq!(f.state.next_background_wake(NOW, 1).unwrap(), Some(NOW));
    f.state.reserve_daily_run("due", NOW, 1).unwrap();
    assert_eq!(f.state.next_background_wake(NOW, 1).unwrap(), Some(NOW + 10));
    f.state.revoke_xite("future").unwrap();
    assert_eq!(f.state.next_background_wake(NOW, 1).unwrap(), Some((NOW / 86400 + 1) * 86400));
    f.state.revoke_xite("due").unwrap();
    assert_eq!(f.state.next_background_wake(NOW, 1).unwrap(), None);
}

#[test]
fn mobile_wake_rechecks_only_transient_inspection_pauses_across_restarts() {
    for reason in ["declaration_unavailable", "content_incomplete"] {
        let f = fixture();
        granted_job(&f, "missing", Missed::Skip);
        f.state.set_job_paused("missing", "sync", Some(reason)).unwrap();
        let state = DurableState::open(&f.db_path).unwrap();
        let retry = NOW + crate::INSPECTION_RECHECK;
        assert_eq!(state.next_background_wake(NOW, 1).unwrap(), Some(retry));
        assert!(state.due_jobs(retry).unwrap().is_empty());
        assert_eq!(state.next_background_wake(retry, 1).unwrap(), Some(retry + crate::INSPECTION_RECHECK));

        // A normal job can wake the node sooner. A user pause removes it again.
        granted_job(&f, "ready", Missed::Skip);
        assert_eq!(state.next_background_wake(NOW, 1).unwrap(), Some(NOW));
        state.set_job_paused("ready", "sync", Some("user")).unwrap();
        assert_eq!(state.next_background_wake(NOW, 1).unwrap(), Some(retry));

        state.reserve_daily_run("missing", NOW, 1).unwrap();
        assert_eq!(state.next_background_wake(NOW, 1).unwrap(), Some((NOW / SECONDS_PER_DAY + 1) * SECONDS_PER_DAY));
        state.set_job_enabled("missing", "sync", false).unwrap();
        assert_eq!(state.next_background_wake(NOW, 2).unwrap(), None);
        state.set_job_enabled("missing", "sync", true).unwrap();
        let expiring = XiteGrant { expires_unix: Some(retry), ..grant("missing") };
        state.set_xite_grant(&expiring).unwrap();
        assert_eq!(state.next_background_wake(NOW, 2).unwrap(), None);
        state.revoke_xite("missing").unwrap();
        assert_eq!(state.next_background_wake(NOW, 2).unwrap(), None);
    }
    for reason in ["user", "reconcile_required", "program_unsupported", "declaration_outgrew_grant", "unknown"] {
        let f = fixture();
        granted_job(&f, "paused", Missed::Skip);
        f.state.set_job_paused("paused", "sync", Some(reason)).unwrap();
        assert_eq!(f.state.next_background_wake(NOW, 1).unwrap(), None, "{reason}");
    }
}
