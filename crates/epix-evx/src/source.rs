//! Read the source beside a bound EVX entry without giving the caller a path
//! to open. Only the required files of the same signed root are eligible.

use epix_ui::AppState;
use epix_xite::XiteStorage;
use evx_api::strict;
use evx_declaration::PinnedFile;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::service::{Inspection, Integrity};

pub(crate) const PROFILE: &str = "assemblyscript-0.28.21-evx-v1";
pub(crate) const MAX_SOURCE: u64 = 64 * 1024;
const MAX_RECIPE: u64 = 4096;
const SDK: &[u8] = include_bytes!("../../../ui/media/evx-sdk.ts");

#[derive(Debug)]
pub(crate) struct Capture {
    pub(crate) fingerprint: String,
    pub(crate) source: String,
    pub(crate) recipe: String,
    pub(crate) wasm: Vec<u8>,
    pub(crate) source_path: String,
    pub(crate) recipe_path: String,
}

struct Inputs<'a> {
    fingerprint: String,
    source: PinnedFile,
    recipe: PinnedFile,
    entry: &'a PinnedFile,
}

fn pin(path: String, meta: &Value, max_bytes: u64) -> Result<PinnedFile, String> {
    evx_api::validate_relative_path(&path).map_err(|e| e.to_string())?;
    let size = meta["size"]
        .as_u64()
        .filter(|size| *size <= max_bytes)
        .ok_or_else(|| format!("{path}: invalid signed size or larger than {max_bytes} bytes"))?;
    let sha512 = meta["sha512"]
        .as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
        .ok_or_else(|| format!("{path}: invalid signed hash"))?;
    Ok(PinnedFile {
        path,
        size,
        sha512: sha512.to_owned(),
    })
}

fn inputs<'a>(inspection: &'a Inspection, program: &str) -> Result<Option<Inputs<'a>>, String> {
    // inspect() has checked the root signature and bound the entry to its files.
    if inspection.integrity != Integrity::Verified
        || inspection.content["address"] != inspection.xite
    {
        return Err("EVX source requires a complete, signed root for this xite".into());
    }
    let bound = inspection
        .bound
        .get(program)
        .ok_or("Unknown or unusable EVX program")?;
    let Some(stem) = bound.entry.path.strip_suffix(".wasm") else {
        return Ok(None);
    };
    let source_path = format!("{stem}.ts");
    let recipe_path = match stem.rsplit_once('/') {
        Some((dir, _)) => format!("{dir}/build.json"),
        None => "build.json".to_owned(),
    };
    let files = &inspection.content["files"];
    let (Some(src), Some(build)) = (files.get(&source_path), files.get(&recipe_path)) else {
        return Ok(None);
    };
    let source = pin(source_path, src, MAX_SOURCE)?;
    let recipe = pin(recipe_path, build, MAX_RECIPE)?;

    // The declaration digest alone stays the same across file replacements.
    // BoundProgram includes the program id, entry and ordered dependency pins.
    let binding = serde_json::to_vec(&(
        PROFILE,
        epix_ui::evx_compiler_hash(),
        &inspection.xite,
        &inspection.digest,
        bound,
        &source,
        &recipe,
    ))
    .map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    hash.update(b"evx-source-v1\0");
    hash.update(Sha256::digest(SDK));
    hash.update(binding);
    Ok(Some(Inputs {
        fingerprint: hex::encode(hash.finalize()),
        source,
        recipe,
        entry: &bound.entry,
    }))
}

/// Compute the cache key without reading a program or compiling during inspection.
pub(crate) fn fingerprint(inspection: &Inspection, program: &str) -> Option<String> {
    inputs(inspection, program)
        .ok()
        .flatten()
        .map(|i| i.fingerprint)
}

async fn read(app: &AppState, xite: &str, pin: &PinnedFile) -> Result<Vec<u8>, String> {
    let bytes = app
        .read_xite_file_bounded(xite, &pin.path, pin.size)
        .await?;
    if bytes.len() as u64 != pin.size || XiteStorage::hash_bytes(&bytes) != pin.sha512 {
        return Err(format!("{} does not match the signed root", pin.path));
    }
    Ok(bytes)
}

fn check_recipe(raw: &str) -> Result<(), String> {
    let recipe = strict::parse(raw.as_bytes()).map_err(|_| "Invalid build.json")?;
    let profile = recipe
        .as_object()
        .filter(|object| object.len() == 1)
        .and_then(|object| object.get("profile"))
        .and_then(strict::Value::as_str)
        .ok_or("build.json must contain only the compiler profile")?;
    if profile != PROFILE {
        return Err(format!(
            "Unsupported EVX compiler profile. Expected {PROFILE}"
        ));
    }
    Ok(())
}

/// Return the exact inputs and binary from one signed snapshot. A missing
/// source pair is normal for a Xite published without a build recipe.
pub(crate) async fn capture(
    app: &AppState,
    inspection: &Inspection,
    program: &str,
) -> Result<Option<Capture>, String> {
    let Some(inputs) = inputs(inspection, program)? else {
        return Ok(None);
    };
    let xite = &inspection.xite;
    let recipe = String::from_utf8(read(app, xite, &inputs.recipe).await?)
        .map_err(|_| "build.json must be UTF-8")?;
    check_recipe(&recipe)?;
    let source = String::from_utf8(read(app, xite, &inputs.source).await?)
        .map_err(|_| "EVX source must be UTF-8")?;
    let wasm = read(app, xite, inputs.entry).await?;
    Ok(Some(Capture {
        fingerprint: inputs.fingerprint,
        source,
        recipe,
        wasm,
        source_path: inputs.source.path,
        recipe_path: inputs.recipe.path,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EvxService;
    use epix_ui::XiteEntry;
    use serde_json::json;

    #[test]
    fn recipe_only_selects_the_pinned_profile() {
        let recipe = json!({"profile": PROFILE}).to_string();
        check_recipe(&recipe).unwrap();
        for invalid in [
            json!({"profile": PROFILE, "transform": "custom.js"}).to_string(),
            json!({"profile": "other"}).to_string(),
            json!([PROFILE]).to_string(),
            format!(r#"{{"profile":"{PROFILE}","profile":"{PROFILE}"}}"#),
        ] {
            assert!(check_recipe(&invalid).is_err());
        }
    }

    #[test]
    fn source_pins_require_bounded_sizes_and_canonical_hashes() {
        for (path, limit) in [("run.ts", MAX_SOURCE), ("build.json", MAX_RECIPE)] {
            let mut meta = json!({"sha512": "a".repeat(64), "size": limit});
            assert!(pin(path.into(), &meta, limit).is_ok());
            assert!(pin("../escape.ts".into(), &meta, limit).is_err());
            meta["size"] = json!(limit + 1);
            assert!(pin(path.into(), &meta, limit).is_err());
            meta["size"] = json!(1);
            meta["sha512"] = json!("A".repeat(64));
            assert!(pin(path.into(), &meta, limit).is_err());
        }
    }

    #[tokio::test]
    async fn source_uses_only_the_signed_pair_and_binary_of_the_selected_program() {
        let app = AppState::new("test");
        let service = EvxService::for_node(&app, None).unwrap();
        let key = epix_crypt::new_seed();
        let xite = epix_crypt::privatekey_to_address(&key).unwrap();
        let root = service.root().join("fixture");
        std::fs::create_dir_all(root.join("evx")).unwrap();
        let storage = XiteStorage::new(root);
        let source = "export function run(): i32 { return 0; }";
        let recipe = json!({"profile": PROFILE}).to_string();
        let wasm = wat::parse_str(
            r#"(module (memory (export "memory") 1) (func (export "run") (result i32) i32.const 0))"#
        ).unwrap();
        let mut content = json!({
            "address": xite, "modified": 1_700_000_000, "files": {},
            "evx": {"version": 1, "programs": {"calc": {
                "runtime_profile": "wasm-core-v1", "entry": "evx/main.wasm",
                "capabilities": [], "allow_run_once": true,
            }}}
        });
        let inputs = [
            ("evx/main.wasm", wasm.as_slice()),
            ("evx/main.ts", source.as_bytes()),
            ("evx/build.json", recipe.as_bytes()),
        ];
        for (path, bytes) in inputs {
            storage.write(path, bytes).unwrap();
            content["files"][path] = json!({
                "size": bytes.len(), "sha512": XiteStorage::hash_bytes(bytes),
            });
        }
        epix_content::sign(&mut content, &key).unwrap();
        storage
            .write(
                "content.json",
                epix_content::dumps_content(&content).as_bytes(),
            )
            .unwrap();
        app.add_xite(
            &xite,
            XiteEntry {
                storage: storage.clone(),
                content: Some(content),
            },
        )
        .await;
        let inspected = service.inspect(&app, &xite).await.unwrap();
        let captured = capture(&app, &inspected, "calc").await.unwrap().unwrap();
        assert_eq!(captured.source, source);
        assert_eq!(captured.recipe, recipe);
        assert_eq!(captured.source_path, "evx/main.ts");
        assert_eq!(captured.recipe_path, "evx/build.json");
        assert_eq!(captured.wasm, wasm);
        let original = fingerprint(&inspected, "calc").unwrap();
        assert_eq!(original, captured.fingerprint);
        assert!(capture(&app, &inspected, "../calc").await.is_err());

        for (path, bytes) in inputs {
            // A local, same-size edit cannot pass the signed hash check.
            let mut changed = bytes.to_vec();
            changed[0] ^= 1;
            storage.write(path, &changed).unwrap();
            assert!(capture(&app, &inspected, "calc").await.is_err());
            storage.write(path, bytes).unwrap();

            // A different signed pin invalidates the old result even with
            // the same declaration digest.
            let mut updated = inspected.clone();
            updated.content["files"][path]["sha512"] = json!(XiteStorage::hash_bytes(&changed));
            let bound =
                evx_declaration::bind(&updated.declaration, "calc", &updated.content).unwrap();
            updated.bound.insert("calc".into(), bound);
            assert_ne!(fingerprint(&updated, "calc").unwrap(), original);
        }
        let mut unavailable = inspected.clone();
        let pin = unavailable.content["files"]
            .as_object_mut()
            .unwrap()
            .remove("evx/main.ts")
            .unwrap();
        unavailable.content["files_optional"] = json!({"evx/main.ts":pin});
        assert!(capture(&app, &unavailable, "calc").await.unwrap().is_none());
        for integrity in [Integrity::Unsigned, Integrity::Incomplete] {
            let mut untrusted = inspected.clone();
            untrusted.integrity = integrity;
            assert!(fingerprint(&untrusted, "calc").is_none());
            assert!(capture(&app, &untrusted, "calc").await.is_err());
        }
    }
}
