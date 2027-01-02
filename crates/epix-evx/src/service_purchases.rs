//! The signed guest can request a poll by returning 1. All inputs to
//! delivery come from the node's separately authorized offers for this Xite.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use epix_ui::AppState;
use evx_api::{Capability, RunResult, Status};

use super::{bounded_message, Admitted, Authority};

fn requested(
    result: &RunResult,
    authority: Authority,
    capabilities: &BTreeSet<Capability>,
    checkpointed: bool,
) -> bool {
    checkpointed
        && authority == Authority::Scheduled
        && capabilities.len() == 1
        && capabilities.contains(&Capability::PurchasesFulfill)
        && result.worker_started
        && result.status == Status::Ok
        && result.value == Some(1)
        && !result.effect_outcome_unknown
        && result.host_cancellation.is_none()
}

pub(super) async fn fulfill(
    app: &Arc<AppState>,
    xite: &str,
    admitted: &Admitted,
    result: &mut RunResult,
    checkpointed: bool,
    deadline: Instant,
    authorized: &(dyn Fn() -> Result<(), String> + Send + Sync),
) {
    if !requested(
        result,
        admitted.authority,
        &admitted.capabilities,
        checkpointed,
    ) {
        return;
    }
    let (status, reason) = match authorized() {
        Err(error) => (Status::Denied, error),
        Ok(()) => {
            let work = app.fulfill_purchases(xite, authorized, deadline);
            match tokio::time::timeout_at(deadline.into(), work).await {
                Ok(Ok(())) => return,
                Ok(Err(error)) => (Status::Error, error),
                Err(_) => (
                    Status::Timeout,
                    "Purchase delivery deadline exceeded".into(),
                ),
            }
        }
    };
    result.status = status;
    result.error = Some(bounded_message(&reason));
    result.value = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_approved_job_with_a_clean_explicit_request_can_deliver() {
        let caps = [Capability::PurchasesFulfill].into();
        let scheduled = Authority::Scheduled;
        let mut run = RunResult {
            status: Status::Ok,
            worker_started: true,
            value: Some(1),
            error: None,
            ..RunResult::denied("unused")
        };
        assert!(requested(&run, scheduled, &caps, true));
        assert!(!requested(&run, scheduled, &caps, false));
        assert!(!requested(&run, Authority::Once, &caps, true));
        assert!(!requested(&run, Authority::Grant, &caps, true));
        assert!(!requested(&run, scheduled, &BTreeSet::new(), true));
        let mixed = [Capability::PurchasesFulfill, Capability::WorkspaceRead].into();
        assert!(!requested(&run, scheduled, &mixed, true));
        run.value = Some(0);
        assert!(!requested(&run, scheduled, &caps, true));
        run.value = Some(1);
        run.status = Status::Timeout;
        assert!(!requested(&run, scheduled, &caps, true));
    }
}
