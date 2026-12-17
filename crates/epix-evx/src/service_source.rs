//! Bind a locally rebuilt entry to the exact signed inputs and the embedded
//! compiler. The wrapper owns compilation. The node owns all comparisons,
//! policy changes, and decisions about which captured bytes may run.

use super::{xite_id, EvxService, Inspection, Integrity, SHOWN_CHANGED};
use crate::source::{capture, fingerprint, Capture, PROFILE};
use epix_ui::{evx_compiler_hash, AppState};
use evx_state::SourcePolicy;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SDK: &str = include_str!("../../../ui/media/evx-sdk.ts");
const RELOAD: &str = "EVX source or compiler changed. Inspect the program again.";

pub(super) fn digest(root: &[u8], required: bool) -> String {
    let mut hash = Sha256::new();
    hash.update(b"evx-source-review-v1");
    hash.update(evx_compiler_hash());
    hash.update([u8::from(required)]);
    hash.update(root);
    hex::encode(hash.finalize())
}

impl Inspection {
    pub(crate) fn check_review(&self, expected: Option<&str>) -> Result<(), String> {
        if expected.is_some_and(|expected| expected != self.source_digest) {
            return Err(SHOWN_CHANGED.into());
        }
        Ok(())
    }

    pub(super) fn source_summary(&self, program: &str) -> Value {
        let key = fingerprint(self, program);
        let status = match (&key, self.source_policy.checks.get(program)) {
            (None, _) => "unavailable",
            (Some(key), Some((last, matched))) if key == last => {
                if *matched {
                    "verified"
                } else {
                    "mismatch"
                }
            }
            _ => "unverified",
        };
        json!({"status": status, "fingerprint": key})
    }

    pub(super) fn source_blocks(&self, program: &str) -> bool {
        self.source_policy.required
            && !matches!(
                self.source_policy.checks.get(program),
                Some((key, true)) if fingerprint(self, program).as_ref() == Some(key)
            )
    }

    // A verified entry may be replaced on disk without a manifest change.
    // Recheck signed bytes before displaying a cached success. Never run the
    // compiler as a side effect of inspection.
    pub(super) async fn checked_summary(&self, app: &AppState, program: &str) -> Value {
        let mut status = self.source_summary(program);
        if status["status"] == "verified"
            && !matches!(capture(app, self, program).await, Ok(Some(_)))
        {
            status["status"] = json!("unverified");
        }
        status
    }

    pub(crate) async fn source_proof(
        &self,
        app: &AppState,
        program: &str,
    ) -> Result<Option<String>, String> {
        if !self.source_policy.required {
            return Ok(None);
        }
        if self.source_blocks(program) {
            return Err(format!(
                "Verified source is required for {program}. Verify it in the EVX console."
            ));
        }
        let snapshot = capture(app, self, program)
            .await?
            .ok_or("Verified source is unavailable")?;
        Ok(Some(snapshot.fingerprint))
    }
}

fn inputs(snapshot: Capture, status: &str) -> Value {
    json!({
        "status": status,
        "fingerprint": snapshot.fingerprint,
        "source": snapshot.source,
        "source_path": snapshot.source_path,
        "recipe": snapshot.recipe,
        "recipe_path": snapshot.recipe_path,
        "profile": PROFILE,
        "compiler_sha256": evx_compiler_hash(),
        "sdk": SDK,
        "wasm_sha256": hex::encode(Sha256::digest(&snapshot.wasm)),
    })
}

impl EvxService {
    pub(crate) async fn read_source(
        &self,
        app: &AppState,
        xite: &str,
        program: &str,
        expected: Option<&str>,
    ) -> Result<Value, String> {
        let inspection = self.inspect(app, xite).await?;
        let summary = inspection.source_summary(program);
        if expected.is_some_and(|key| summary["fingerprint"] != key) {
            return Err(RELOAD.into());
        }
        let Some(snapshot) = capture(app, &inspection, program).await? else {
            return Ok(summary);
        };
        Ok(inputs(
            snapshot,
            summary["status"].as_str().unwrap_or("unverified"),
        ))
    }

    pub(crate) async fn check_build(
        &self,
        app: &AppState,
        xite: &str,
        target: Option<(&str, &str)>,
        wasm: Vec<u8>,
    ) -> Result<Value, String> {
        let wasm = tokio::task::spawn_blocking(move || {
            evx_validation::validate::validate_module(&wasm)
                .map_err(|error| format!("Unsupported EVX Wasm: {error}"))?;
            Ok::<_, String>(wasm)
        })
        .await
        .map_err(|_| "Wasm validation failed")??;
        let hash = hex::encode(Sha256::digest(&wasm));
        let Some((program, expected)) = target else {
            return Ok(json!({
                "profile": PROFILE, "recipe": json!({"profile":PROFILE}).to_string(),
                "sdk": SDK, "compiler_sha256": evx_compiler_hash(), "wasm_sha256": hash,
                "size": wasm.len(),
            }));
        };

        // Re-read after compilation. Neither a claim of equality nor a
        // reference binary from the client is accepted.
        let inspection = self.inspect(app, xite).await?;
        let snapshot = capture(app, &inspection, program).await?.ok_or(RELOAD)?;
        if snapshot.fingerprint != expected {
            return Err(RELOAD.into());
        }
        let matched = snapshot.wasm == wasm;
        {
            let _policy = self
                .source_lock
                .lock()
                .map_err(|_| "EVX policy unavailable")?;
            self.state
                .record_source_check(xite, program, expected, matched)
                .map_err(|e| format!("EVX source check: {e}"))?;
        }
        self.refresh_source_jobs(inspection)?;
        Ok(json!({
            "fingerprint": expected,
            "status": if matched { "verified" } else { "mismatch" },
            "rebuilt_sha256": hash,
        }))
    }

    pub(crate) async fn set_source_policy(
        &self,
        app: &AppState,
        xite: &str,
        required: bool,
    ) -> Result<Value, String> {
        xite_id(xite)?;
        {
            let _policy = self
                .source_lock
                .lock()
                .map_err(|_| "EVX policy unavailable")?;
            self.state
                .set_source_required(xite, required)
                .map_err(|e| format!("EVX source policy: {e}"))?;
        }
        // A requirement must remain configurable even when the Xite no
        // longer has an inspectable signed declaration.
        let _ = self.inspect(app, xite).await;
        self.wake();
        Ok(json!({"require_verified_source": required}))
    }

    fn refresh_source_jobs(&self, mut inspection: Inspection) -> Result<(), String> {
        inspection.source_policy = self.source_policy(&inspection.xite)?;
        if inspection.integrity == Integrity::Verified {
            self.register_jobs(&inspection, super::now_unix()?)?;
        }
        self.wake();
        Ok(())
    }

    pub(super) fn source_policy(&self, xite: &str) -> Result<SourcePolicy, String> {
        self.state
            .source_policy(xite)
            .map_err(|e| format!("EVX source policy: {e}"))
    }

    // Called under the same lock as changes to the policy, just before
    // advancing the activation checkpoint. A late opt-in fails closed.
    pub(super) fn check_source_admission(
        &self,
        xite: &str,
        program: &str,
        proof: Option<&str>,
    ) -> Result<(), String> {
        let policy = self.source_policy(xite)?;
        if policy.required
            && !matches!(policy.checks.get(program),
            Some((key, true)) if Some(key.as_str()) == proof)
        {
            return Err("Verified source is required before execution".into());
        }
        Ok(())
    }
}
