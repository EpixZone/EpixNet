//! Signed tracker job and local feed responses shared by both execution profiles.
use epix_ui::AppState;
use epix_xite::XiteStorage;
use serde_json::json;

pub(crate) const TRACKER_REQUEST: &str = r#"(module
  (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{\"op\":\"trackers.refresh\"}")
  (data (i32.const 32) "{\"ok\":true,\"queued\":true}")

  (func (export "run") (result i32)
    (local $i i32)
    ;; Only the broker's positive acknowledgement permits normal completion.
    (if (i32.ne (call $call (i32.const 0) (i32.const 25)
                            (i32.const 128) (i32.const 4096))
                (i32.const 25))
      (then unreachable))
    (loop $compare
      (if (i32.ne (i32.load8_u offset=32 (local.get $i))
                  (i32.load8_u offset=128 (local.get $i)))
        (then unreachable))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $compare (i32.lt_u (local.get $i) (i32.const 25))))
    (i32.const 0)))"#;

pub(crate) fn install_tracker_fixture(
    app: &AppState,
    storage: &XiteStorage,
    root: &mut serde_json::Value,
    owner: &str,
) {
    const PRIMARY: &str = "https://newtrackon.com/api/stable";
    const MIRROR: &str = "https://ngosang.github.io/trackerslist/trackers_best.txt";
    const SECOND: &str = "https://cf.trackerslist.com/best.txt";
    let feeds = json!({"sources": [{"url": PRIMARY, "mirrors": [MIRROR]}, SECOND]});
    let bytes = serde_json::to_vec(&feeds).unwrap();
    storage.write("sources.json", &bytes).unwrap();
    root["inner_path"] = json!("content.json");
    root["evx"]["programs"]["calc"]["limits"] = json!({
        "host_calls": 1, "host_call_seconds": 5, "wall_seconds": 30,
        "fuel": 10000, "memory_bytes": 65536, "storage_bytes": 0
    });
    root["files"]["sources.json"] =
        json!({"size": bytes.len(), "sha512": XiteStorage::hash_bytes(&bytes)});
    root["includes"] = json!({"data/users/content.json": {"signers": [], "signers_required": 1}});
    let mut governor = json!({
        "address": root["address"], "inner_path": "data/users/content.json", "modified": 1,
        "files": {}, "user_contents": {
            "cert_signers": {"xid.epix": ["chain"]},
            "permission_rules": {".*": {
                "files_allowed": "^trackers\\.txt$", "max_size": 131072,
                "files_allowed_optional": "^$", "max_size_optional": 0, "includes_allowed": false
            }}
        }
    });
    epix_content::sign(&mut governor, owner).unwrap();
    storage
        .write(
            "data/users/content.json",
            &serde_json::to_vec(&governor).unwrap(),
        )
        .unwrap();

    // A closed feed map exercises fallback without using external DNS or HTTP.
    crate::trackers::set_test_feeds(
        app,
        [
            (
                MIRROR.into(),
                "# mirror\nudp://one.example:80/announce\ninvalid".into(),
            ),
            (
                SECOND.into(),
                "udp://one.example:80/announce\nhttps://two.example/announce".into(),
            ),
        ]
        .into(),
    );
    // The current slot started an hour ago, outside startup jitter on every host.
    let now = crate::service::now_unix().unwrap();
    root["evx"]["jobs"]["sync"]["schedule"] = json!({
        "type": "daily_utc", "minute": (now / 60 + 1440 - 60) % 1440, "missed": "coalesce"
    });
}
