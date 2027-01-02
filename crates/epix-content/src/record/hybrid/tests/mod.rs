use super::*;
use crate::{live_records, make_container, merge_orset, records_of, user_proof, verify_record_in};

const MANIFEST: &str = "data/users/a.epix/content.json";
const FILE: &str = "data/users/a.epix/nested/comments.json";

struct Author {
    key: String,
    address: String,
}

impl Author {
    fn new() -> Self {
        let key = epix_crypt::new_private_key();
        let address = epix_crypt::privatekey_to_address(&key).unwrap();
        Self { key, address }
    }

    fn record(&self, clock: i64) -> Value {
        json!({
            "author":self.address, "post_id":crate::derive_post_id_keyed(&self.address, "note"),
            "key":"note", "date_added":1, "clock":clock, "supersedes":clock-1,
            "body":format!("version {clock}")
        })
    }

    fn classical(&self, mut record: Value) -> Value {
        record["sign"] = json!(epix_crypt::sign(&record_signed_data(&record), &self.key).unwrap());
        record
    }

    fn scoped(&self, hub: &str, clock: i64, seed: u8) -> Value {
        let mut record = self.record(clock);
        let context = RecordContext::of(hub, FILE, None);
        record["ctx"] = json!(context.expected);
        sign(&mut record, &self.key, &[seed; 32], &context).unwrap();
        record
    }

    fn publish(&self, content: &mut Value, hub: &str, seed: u8) {
        user_proof::sign(content, &self.key, &[seed; 32], hub, MANIFEST).unwrap();
    }

    fn verify(&self, record: &Value, context: &RecordContext) -> Result<(), RecordError> {
        verify_record_in(record, std::slice::from_ref(&self.address), 100, context)
    }
}

fn manifest(hub: &str) -> Value {
    json!({"address":hub, "inner_path":MANIFEST, "modified":1, "files":{}})
}

#[test]
fn open_hub_uses_both_signatures_and_rejects_cross_file_replay() {
    let user = Author::new();
    let hub = &user.address;
    let record = user.scoped(hub, 1, 1);
    let context = RecordContext::of(hub, FILE, None);
    assert_eq!(record[PROOF]["v"], 1);
    assert_eq!(user.verify(&record, &context), Ok(()));
    let elsewhere = RecordContext::of(hub, "data/other.json", None);
    assert_eq!(
        user.verify(&record, &elsewhere),
        Err(RecordError::WrongContext)
    );
    for field in ["body", "sign"] {
        let mut changed = record.clone();
        changed[field] = json!("tampered");
        assert_eq!(
            user.verify(&changed, &context),
            Err(RecordError::BadSignature)
        );
    }
    for field in ["signature", "ml_dsa_65", "signer", "v", "extra"] {
        let mut changed = record.clone();
        changed[PROOF][field] = json!("invalid");
        let resigned = user.classical(changed);
        assert_eq!(
            user.verify(&resigned, &context),
            Err(RecordError::BadSignature)
        );
    }
}

#[test]
fn pathless_calls_are_hub_bound_and_cannot_satisfy_file_bound_policy() {
    let user = Author::new();
    let hub = &user.address;
    let mut record = user.record(1);
    let signing = RecordContext::of(hub, "", None);
    sign(&mut record, &user.key, &[3; 32], &signing).unwrap();
    assert_eq!(record[PROOF]["v"], 2);
    assert_eq!(record[PROOF]["hub"], *hub);
    assert!(record.get("ctx").is_none());
    assert_eq!(user.verify(&record, &RecordContext::unbound()), Ok(()));
    assert!(crate::verify_record(&record, std::slice::from_ref(hub), 100).is_ok());
    let context = RecordContext::of(hub, FILE, None);
    assert_eq!(user.verify(&record, &context), Ok(()));
    let other = RecordContext::of("other", FILE, None);
    assert_eq!(user.verify(&record, &other), Err(RecordError::WrongContext));
    let strict = json!({"record_context":"required"});
    let required = RecordContext::of(hub, FILE, Some(&strict));
    assert_eq!(
        user.verify(&record, &required),
        Err(RecordError::MissingContext)
    );
    let strict_signing = RecordContext::of(hub, "", Some(&strict));
    assert!(sign(&mut record, &user.key, &[3; 32], &strict_signing).is_err());
    let mut forged = record.clone();
    forged["ctx"] = json!(context.expected);
    assert_eq!(
        user.verify(&user.classical(forged), &context),
        Err(RecordError::BadSignature)
    );
    record[PROOF]["hub"] = json!("other");
    assert_eq!(
        user.verify(&user.classical(record), &other),
        Err(RecordError::BadSignature)
    );
}

#[test]
fn signing_invalid_scopes_is_atomic() {
    let user = Author::new();
    let hub = &user.address;
    let mut record = user.record(1);
    let original = record.clone();
    for context in [
        RecordContext::unbound(),
        RecordContext::of("", FILE, None),
        RecordContext::of(hub, FILE, None),
    ] {
        assert!(sign(&mut record, &user.key, &[3; 32], &context).is_err());
        assert_eq!(record, original);
    }
    let invalid = RecordContext::of(hub, "data/../comments.json", None);
    record["ctx"] = json!(invalid.expected);
    assert!(sign(&mut record, &user.key, &[3; 32], &invalid).is_err());
    assert!(sign(&mut json!(null), &user.key, &[3; 32], &invalid).is_err());
}

#[test]
fn linked_signers_retain_independent_pins_and_exact_legacy_history() {
    let alice = Author::new();
    let bob = Author::new();
    let hub = &alice.address;
    let historical = alice.classical(alice.record(1));
    let digest = legacy_digest(&historical);
    assert_eq!(
        digest,
        hex::encode(Sha256::digest(crate::dumps_sorted(&historical)))
    );
    let mut child = manifest(hub);
    child[user_proof::LEGACY] = json!({"nested/comments.json":[digest]});
    alice.publish(&mut child, hub, 1);
    let initial = RecordContext::of(hub, FILE, None).with_user_manifest(Some(&child));
    assert!(bob.verify(&bob.classical(bob.record(4)), &initial).is_err());
    assert!(bob.verify(&bob.scoped(hub, 4, 2), &initial).is_ok());
    bob.publish(&mut child, hub, 2);
    let context = RecordContext::of(hub, FILE, None).with_user_manifest(Some(&child));
    assert!(context.hybrid_required());
    assert_eq!(alice.verify(&historical, &context), Ok(()));
    let other = RecordContext::of(hub, "data/users/a.epix/comments.json", None)
        .with_user_manifest(Some(&child));
    assert_eq!(
        alice.verify(&historical, &other),
        Err(RecordError::BadSignature)
    );
    let old_hub = RecordContext::of("other", FILE, None).with_user_manifest(Some(&child));
    assert!(alice.verify(&historical, &old_hub).is_err());
    let mut backdated = alice.record(1);
    backdated["body"] = json!("different body at same time");
    let backdated = alice.classical(backdated);
    assert_eq!(
        alice.verify(&backdated, &context),
        Err(RecordError::BadSignature)
    );
    let alice_edit = alice.scoped(hub, 2, 1);
    let bob_edit = bob.scoped(hub, 3, 2);
    assert_eq!(alice.verify(&alice_edit, &context), Ok(()));
    assert_eq!(bob.verify(&bob_edit, &context), Ok(()));
    assert_eq!(
        alice.verify(&alice.scoped(hub, 2, 2), &context),
        Err(RecordError::BadSignature)
    );
    assert_eq!(
        bob.verify(&bob.classical(bob.record(4)), &context),
        Err(RecordError::BadSignature)
    );
    let draft = make_container(vec![historical, alice_edit, bob_edit]);
    assert!(check_local_draft(&draft, &context, 100).is_ok());
    let downgraded = make_container(vec![backdated]);
    assert!(check_local_draft(&downgraded, &context, 100).is_err());
    let mut broken = draft;
    broken["post"][1]["body"] = json!("changed");
    assert!(check_local_draft(&broken, &context, 100).is_err());
}

#[test]
fn moderation_checks_actual_signer_without_reassigning_victim() {
    let victim = Author::new();
    let moderator = Author::new();
    let hub = &victim.address;
    let signers = [victim.address.clone(), moderator.address.clone()];
    let mut child = manifest(hub);
    moderator.publish(&mut child, hub, 4);
    let context = RecordContext::of(hub, FILE, None).with_user_manifest(Some(&child));
    let mut tombstone = victim.record(2);
    tombstone["deleted"] = json!(true);
    tombstone["moderated"] = json!(true);
    tombstone["body"] = json!("");
    let stripped = moderator.classical(tombstone.clone());
    assert_eq!(
        verify_record_in(&stripped, &signers, 100, &context),
        Err(RecordError::BadSignature)
    );
    let old = victim.classical(tombstone.clone());
    assert_eq!(
        verify_record_in(&old, &signers, 100, &context),
        Err(RecordError::BadSignature)
    );
    assert!(check_local_draft(&make_container(vec![old]), &context, 100).is_err());
    tombstone["ctx"] = json!(context.expected);
    sign(&mut tombstone, &moderator.key, &[4; 32], &context).unwrap();
    assert_eq!(
        verify_record_in(&tombstone, &signers, 100, &context),
        Ok(())
    );
    assert!(victim.verify(&tombstone, &context).is_err());
}

#[test]
fn shared_folder_history_converges_without_classical_or_key_replacement() {
    let author = Author::new();
    let hub = &author.address;
    let context = RecordContext::of(hub, FILE, None);
    let scoped = author.scoped(hub, 2, 1);
    let post = make_container(vec![scoped.clone()]);
    let old = author.classical(author.record(1));
    let downgrade = author.classical(author.record(3));
    let mut deleted = author.record(4);
    deleted["deleted"] = json!(true);
    deleted["moderated"] = json!(true);
    deleted["body"] = json!("");
    let classical = make_container(vec![old, downgrade, author.classical(deleted)]);
    let combine = |a: &Value, b: &Value| {
        merge_orset(a, b, std::slice::from_ref(&author.address), 100, &context)
    };
    let combined = combine(&post, &classical);
    assert_eq!(combined, combine(&classical, &post));
    assert_eq!(records_of(&combined).len(), 4);
    assert_eq!(live_records(&combined), vec![scoped]);
    let conflict = make_container(vec![author.scoped(hub, 3, 2)]);
    let ambiguous = combine(&combined, &conflict);
    assert_eq!(ambiguous, combine(&conflict, &combined));
    assert!(live_records(&ambiguous).is_empty());
    // Once the real manifest is known, the incompatible key is filtered.
    let mut child = manifest(hub);
    author.publish(&mut child, hub, 1);
    let pinned = context.with_user_manifest(Some(&child));
    let accepted = merge_orset(
        &post,
        &conflict,
        std::slice::from_ref(&author.address),
        100,
        &pinned,
    );
    assert_eq!(accepted, post);
}
