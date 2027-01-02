use super::*;
use crate::state::linked_signer::active;
use epix_chain::{XidIdentityAuth, XidIdentitySnapshot, XidIdentityStatus};
use std::slice::from_ref;

const CALLER: &str = "epix1x8g58j92atv2qt8g3akakh6vufu95ps2v9vvfs";
const INDEX: &str = "epix18c9p9yndy6yrnjweq98t7yv7629xvauesc08vg9uykh7eye4adzssg3m5n";
const KEY: &str = "c8a0a46cce146ea7105b0e42dfb9f5d6429335c8316e9464c36fc159b08daba0";

fn voters(removals: usize, keep: usize) -> Vec<Ballot> {
    (0..removals + keep)
        .map(|i| Ballot {
            xid: format!("community{i}.epix"),
            auth: String::new(),
            key: KEY.into(),
            reason: if i < removals { "abuse" } else { "keep" }.into(),
            signature: String::new(),
        })
        .collect()
}

#[test]
fn cutoff_counts_keep_votes_and_each_xid_once_per_target() {
    for (remove, keep, qualifies) in [(9, 0, false), (10, 3, true), (10, 4, false), (12, 4, true)] {
        let mut votes = voters(remove, keep);
        let mut duplicate = votes[0].clone();
        duplicate.auth = "a second linked device".into();
        duplicate.reason = "malware".into();
        votes.push(duplicate.clone());
        duplicate.key = "a".repeat(64);
        votes.push(duplicate);
        let result = tally(&votes, Some("community0.epix"), 10, 75);
        assert_eq!(
            result[KEY],
            Count {
                remove,
                total: remove + keep,
                own: Some("abuse".into()),
                removed: qualifies,
            }
        );
        assert_eq!(result[&"a".repeat(64)].total, 1);
        votes.reverse();
        assert_eq!(result, tally(&votes, Some("community0.epix"), 10, 75));
    }
    let votes = voters(4, 1);
    assert!(tally(&votes, None, 4, 80)[KEY].removed);
    assert!(!tally(&votes, None, 4, 81)[KEY].removed);
    assert!(!tally(&votes, None, 0, 0)[KEY].removed);
}

#[tokio::test]
async fn linked_devices_cannot_inflate_a_vote_and_conflicts_favor_keep() {
    let state = AppState::new("test");
    assert!(sign(&state, CALLER, INDEX, KEY, "abuse").await.is_err());
    let first = state.test_link_identity("communitylinks").await;
    let remove = sign(&state, CALLER, INDEX, KEY, "malware").await.unwrap();
    assert_eq!(remove.auth, first);
    let second = state.test_link_identity("communitylinks").await;
    state.identity_select(CALLER, Some(&second)).await.unwrap();
    let keep = sign(&state, CALLER, INDEX, KEY, "keep").await.unwrap();
    assert_eq!(keep.auth, second);
    let mut votes = [remove, keep];
    let peer = AppState::new("test");
    assert!(verify(&peer, INDEX, &votes, &[]).await.unwrap().is_empty());
    let result = tally(&votes, Some("communitylinks.epix"), 1, 75);
    assert_eq!(
        result[KEY],
        Count {
            remove: 0,
            total: 1,
            own: Some("keep".into()),
            removed: false,
        }
    );
    votes.reverse();
    assert_eq!(result, tally(&votes, Some("communitylinks.epix"), 1, 75));
}

#[tokio::test]
async fn signed_vote_rejects_substitution_unknown_fields_and_replay() {
    let state = AppState::new("test");
    state.test_link_identity("communityproof").await;
    let vote = sign(&state, CALLER, INDEX, KEY, "scam").await.unwrap();
    assert!(verify(&state, INDEX, from_ref(&vote), &[])
        .await
        .unwrap()
        .is_empty());
    assert!(verify(&state, CALLER, from_ref(&vote), &[]).await.is_err());
    for changed in [
        Ballot {
            reason: "keep".into(),
            ..vote.clone()
        },
        Ballot {
            key: "a".repeat(64),
            ..vote.clone()
        },
        Ballot {
            auth: CALLER.into(),
            ..vote.clone()
        },
        Ballot {
            xid: "different.epix".into(),
            ..vote.clone()
        },
        Ballot {
            signature: String::new(),
            ..vote.clone()
        },
    ] {
        assert!(check_signatures(INDEX, &[changed], &[]).is_err());
    }
    let mut serialized = serde_json::to_value(&vote).unwrap();
    assert!(!serialized.to_string().contains(CALLER));
    serialized["address"] = CALLER.into();
    assert!(serde_json::from_value::<Ballot>(serialized).is_err());
    for (key, choice) in [
        (KEY, "spam with notes"),
        (CALLER, "keep"),
        (&"A".repeat(64), "keep"),
    ] {
        assert!(sign(&state, CALLER, INDEX, key, choice).await.is_err());
    }
}

#[tokio::test]
async fn a_valid_signature_does_not_prove_the_claimed_xid() {
    let state = AppState::new("test");
    let author = state.test_link_identity("communityauthor").await;
    state.test_link_identity("communityclaim").await;
    let xid = "communityclaim.epix";
    let key = state.identity_auth_privatekey(&author).await.unwrap();
    let statement = payload(INDEX, xid, &author, Statement::Vote(KEY, "abuse")).unwrap();
    let vote = Ballot {
        xid: xid.into(),
        auth: author,
        key: KEY.into(),
        reason: "abuse".into(),
        signature: epix_crypt::sign(&statement, &key).unwrap(),
    };
    check_signatures(INDEX, from_ref(&vote), &[]).unwrap();
    assert_eq!(
        verify(&state, INDEX, &[vote], &[]).await.unwrap(),
        BTreeSet::from([xid.to_string()])
    );
}

#[tokio::test]
async fn listings_are_bound_to_the_content_and_index_and_cannot_become_votes() {
    let state = AppState::new("test");
    state.test_link_identity("communityentry").await;
    let data = r#"{"title":"Example"}"#;
    let (xid, auth, signature) = sign_entry(&state, CALLER, INDEX, data).await.unwrap();
    let mut entry = (
        xid.clone(),
        auth.clone(),
        signature.clone(),
        data.to_string(),
    );
    assert!(verify(&state, INDEX, &[], from_ref(&entry))
        .await
        .unwrap()
        .is_empty());
    assert!(verify(&state, CALLER, &[], from_ref(&entry)).await.is_err());
    let vote = Ballot {
        xid,
        auth,
        signature,
        key: KEY.into(),
        reason: "scam".into(),
    };
    assert!(check_signatures(INDEX, &[vote], &[]).is_err());
    entry.3.push(' ');
    assert!(check_signatures(INDEX, &[], &[entry]).is_err());
    assert!(
        sign_entry(&state, CALLER, INDEX, &"x".repeat(MAX_ENTRY_BYTES + 1))
            .await
            .is_err()
    );
}

#[test]
fn only_an_explicitly_active_matching_chain_identity_is_authorized() {
    let name = "directory.epix";
    let mut snapshot = XidIdentitySnapshot {
        canonical_name: name.into(),
        identities: vec![XidIdentityAuth {
            auth_address: CALLER.into(),
            status: XidIdentityStatus::Active,
            revoked_at: 0,
            revoked_at_time: 0,
        }],
        finality: None,
    };
    assert!(active(&snapshot, name, CALLER));
    assert!(!active(&snapshot, "different.epix", CALLER));
    assert!(!active(&snapshot, name, "unknown"));
    snapshot.identities[0].revoked_at = 1;
    assert!(!active(&snapshot, name, CALLER));
    snapshot.identities[0].revoked_at = 0;
    snapshot.identities[0].revoked_at_time = 1;
    assert!(!active(&snapshot, name, CALLER));
    snapshot.identities[0].revoked_at_time = 0;
    let mut revoked = snapshot.identities[0].clone();
    revoked.status = XidIdentityStatus::Revoked;
    snapshot.identities.push(revoked);
    assert!(!active(&snapshot, name, CALLER));
}
