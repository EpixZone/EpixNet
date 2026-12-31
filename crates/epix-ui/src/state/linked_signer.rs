//! Fresh signing authority checks shared by creator proofs and community records.

use crate::AppState;
use epix_chain::{XidIdentitySnapshot, XidIdentityStatus};
use std::collections::BTreeSet;

pub(crate) fn canonical_xid(xid: &str) -> bool {
    xid.strip_suffix(".epix").is_some_and(|name| {
        name.len() <= 64
            && AppState::valid_xid_label(name)
            && !name.ends_with('-')
            && epix_core::classify_label(name) == epix_core::LabelClass::Name
    })
}

pub(crate) fn active(snapshot: &XidIdentitySnapshot, xid: &str, auth: &str) -> bool {
    snapshot.canonical_name == xid
        && snapshot.status_for(auth) == Some(XidIdentityStatus::Active)
        && snapshot
            .identities
            .iter()
            .filter(|i| i.auth_address == auth)
            .all(|i| i.revoked_at == 0 && i.revoked_at_time == 0)
}

pub(crate) async fn linked(
    state: &AppState,
    xid: &str,
    signers: &BTreeSet<&str>,
) -> Result<bool, String> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(links) = crate::state::xid_test::lookup(xid) {
        return Ok(signers.iter().all(|auth| {
            links.iter().any(|link| {
                link.address == *auth
                    && link.active
                    && link.revoked_at == 0
                    && link.revoked_at_time == 0
            })
        }));
    }
    let snapshot = state
        .xid_identity_snapshot(xid)
        .await
        .map_err(|_| "Cannot verify linked identities against the chain")?;
    Ok(snapshot.is_some_and(|s| signers.iter().all(|auth| active(&s, xid, auth))))
}
