use epix_content::{
    make_container, merge_orset, publisher, record::hybrid, record_signed_data, records_of,
    verify_content_file, verify_record_in, RecordContext, VerifyContext,
};
use serde_json::{json, Value};

const PATH: &str = "data/posts.json";

struct Hub {
    key: String,
    owner: String,
    author_key: String,
    author: String,
    moderator_key: String,
    moderator: String,
    root: Value,
}

fn pair() -> (String, String) {
    let key = epix_crypt::new_private_key();
    let name = epix_crypt::privatekey_to_address(&key).unwrap();
    (key, name)
}

impl VerifyContext for Hub {
    fn xite_address(&self) -> &str {
        &self.owner
    }
    fn loaded_content(&self, _: &str) -> Option<Value> {
        Some(self.root.clone())
    }
}

impl Hub {
    fn new() -> Self {
        let (key, owner) = pair();
        let (author_key, author) = pair();
        let (moderator_key, moderator) = pair();
        let mut root = json!({
            "address":owner, "inner_path":"content.json", "modified":1,"files":{},
            hybrid::KEYS: {
                &author: hybrid::enrollment(&author, &[1;32]).unwrap()["fingerprint"],
                &moderator: hybrid::enrollment(&moderator, &[2;32]).unwrap()["fingerprint"],
            }
        });
        publisher::sign(&mut root, &key, &[3; 32]).unwrap();
        Self {
            key,
            owner,
            author_key,
            author,
            moderator_key,
            moderator,
            root,
        }
    }

    fn context(&self) -> RecordContext {
        RecordContext::of(&self.owner, PATH, Some(&self.root))
    }

    fn record(&self) -> Value {
        let mut record = json!({
            "author":self.author,"post_id":17,"clock":1,"key":"note",
            "date_added":1,"body":"text","ctx":self.context().expected,
        });
        hybrid::sign(&mut record, &self.author_key, &[1; 32], &self.context()).unwrap();
        record
    }

    fn allowed(&self) -> [String; 2] {
        [self.author.clone(), self.moderator.clone()]
    }

    fn verify(&self, record: &Value) -> bool {
        verify_record_in(record, &self.allowed(), 100, &self.context()).is_ok()
    }
}

fn classical(record: &mut Value, key: &str) {
    record["sign"] = json!(epix_crypt::sign(&record_signed_data(record), key).unwrap());
}

#[test]
fn a_roster_requires_both_signatures_the_pinned_key_and_the_exact_file() {
    let hub = Hub::new();
    let post = hub.record();
    assert!(hub.verify(&post));
    let mut changed = post.clone();
    changed["body"] = json!("edited");
    classical(&mut changed, &hub.author_key);
    assert!(!hub.verify(&changed));
    let mut stripped = post.clone();
    stripped.as_object_mut().unwrap().remove(hybrid::PROOF);
    classical(&mut stripped, &hub.author_key);
    assert!(!hub.verify(&stripped));
    let valid_draft = make_container(vec![post.clone()]);
    let invalid_draft = make_container(vec![post.clone(), stripped.clone()]);
    assert!(hybrid::check_local_draft(&valid_draft, &hub.context(), 100).is_ok());
    assert!(hybrid::check_local_draft(&invalid_draft, &hub.context(), 100).is_err());
    assert!(verify_record_in(
        &stripped,
        &hub.allowed(),
        100,
        &RecordContext::of(&hub.owner, PATH, None)
    )
    .is_ok());
    let replay = RecordContext::of(&hub.owner, "data/other.json", Some(&hub.root));
    assert!(verify_record_in(&post, &hub.allowed(), 100, &replay).is_err());
    let mut switched = post.clone();
    assert!(hybrid::sign(&mut switched, &hub.author_key, &[9; 32], &hub.context()).is_err());
    let mut other = hub.root.clone();
    other[hybrid::KEYS][&hub.author] =
        hybrid::enrollment(&hub.author, &[9; 32]).unwrap()["fingerprint"].clone();
    assert!(verify_record_in(
        &post,
        &hub.allowed(),
        100,
        &RecordContext::of(&hub.owner, PATH, Some(&other))
    )
    .is_err());
    let merged = merge_orset(
        &make_container(vec![stripped, post.clone()]),
        &make_container(vec![changed, post.clone()]),
        &hub.allowed(),
        100,
        &hub.context(),
    );
    assert_eq!(records_of(&merged), vec![post]);
}

#[test]
fn only_a_moderated_deletion_may_use_a_distinct_author_and_both_proofs_must_match() {
    let hub = Hub::new();
    let mut record = hub.record();
    hybrid::sign(&mut record, &hub.moderator_key, &[2; 32], &hub.context()).unwrap();
    assert!(!hub.verify(&record));
    record["body"] = json!("");
    record["deleted"] = json!(true);
    record["moderated"] = json!(true);
    hybrid::sign(&mut record, &hub.moderator_key, &[2; 32], &hub.context()).unwrap();
    assert!(hub.verify(&record));
    classical(&mut record, &hub.author_key);
    assert!(!hub.verify(&record));
}

#[test]
fn only_the_hybrid_owner_can_enroll_and_retire_record_keys() {
    let mut hub = Hub::new();
    let post = hub.record();
    assert!(verify_content_file("content.json", &hub.root, 8192, &hub).is_ok());
    let mut replacement = hub.root.clone();
    replacement[hybrid::KEYS][&hub.author] = json!("a".repeat(64));
    publisher::sign(&mut replacement, &hub.key, &[3; 32]).unwrap();
    assert!(verify_content_file("content.json", &replacement, 8192, &hub).is_err());
    let mut removed = hub.root.clone();
    removed.as_object_mut().unwrap().remove(hybrid::KEYS);
    publisher::sign(&mut removed, &hub.key, &[3; 32]).unwrap();
    assert!(verify_content_file("content.json", &removed, 8192, &hub).is_err());
    let mut retired = hub.root.clone();
    retired[hybrid::KEYS][&hub.author] = Value::Null;
    publisher::sign(&mut retired, &hub.key, &[3; 32]).unwrap();
    assert!(verify_content_file("content.json", &retired, 8192, &hub).is_ok());
    let prior = std::mem::replace(&mut hub.root, retired);
    assert!(verify_content_file("content.json", &prior, 8192, &hub).is_err());
    assert!(!hub.verify(&post));
}

#[test]
fn invalid_rosters_fail_before_owner_approval() {
    let hub = Hub::new();
    for invalid in [json!(false), json!({"bad":null}), json!({&hub.author:"a"})] {
        let mut candidate = hub.root.clone();
        candidate[hybrid::KEYS] = invalid;
        assert!(publisher::sign(&mut candidate, &hub.key, &[3; 32]).is_err());
    }
    let mut legacy = hub.root.clone();
    legacy.as_object_mut().unwrap().remove(publisher::POLICY);
    epix_content::sign(&mut legacy, &hub.key).unwrap();
    assert!(verify_content_file("content.json", &legacy, 500, &hub).is_err());
    assert!(publisher::check_transition(&Value::Null, &legacy).is_err());
}
