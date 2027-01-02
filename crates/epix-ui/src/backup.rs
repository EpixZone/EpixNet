//! The Backup & Restore wizard (`/Backup`): create component-selectable backup
//! archives of the node's data, list/download/delete them, and restore one -
//! including archives uploaded from another device.
//!
//! Archive format (format_version 1): a plain ZIP whose first entry is an
//! unencrypted `manifest.json` describing what the archive holds. Data entries
//! are deflate-compressed; with a password they are AES-256 encrypted (AE-2),
//! so wrong passwords and tampering are both detected, and the archive still
//! opens in standard zip tools as a disaster-recovery escape hatch. Entry names
//! always use forward slashes, so a backup made on one OS restores on any
//! other. Restoring never applies live: the selection is staged under
//! `<data_root>/restore-pending/` and applied by [`apply_pending_restore`] on
//! the next node start, before anything reads the data dir - the same
//! applies-on-restart approach as changing the data directory.

use crate::state::AppState;
use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// The newest backup archive format this build can restore. An archive with a
/// larger `format_version` was made by a newer EpixNet; restoring it here is
/// refused instead of guessing.
pub const SUPPORTED_BACKUP_FORMAT: u32 = 1;

/// Subdirectory of the data root where backups are stored. Excluded from the
/// archives themselves by the component whitelist.
const BACKUPS_DIR: &str = "backups";

/// Staging area for a restore awaiting the next start.
const PENDING_DIR: &str = "restore-pending";

/// The component keys, in display order.
const COMPONENTS: &[&str] = &["keys", "config", "xites", "transport"];

/// The onion service's permanent identity key in the Arti keystore (the
/// `.onion` address derives from it). "epix" is the nickname the runtime
/// launches the service under (`launch_onion_service("epix", ...)`). The
/// sibling `ks_hs_blind_id`/`ks_hs_desc_sign` files are time-bound keys
/// derived from this one - they regenerate, so they are NOT backed up, and
/// neither is any other Tor state (guards, circuits: transient, and wrong to
/// move between machines).
const ONION_KEY_REL: &str = "tor/state/keystore/hss/epix/ks_hs_id.ed25519_expanded_private";

/// The I2P destination keypair (the `.b32.i2p` address derives from it). The
/// embedded router's own transport keys (`ntcp2.keys`, `ssu2.keys`,
/// `static.key`, `signing.key`) are a router identity, not the hosting
/// address, and must stay per-machine.
const I2P_KEY_REL: &str = "i2p/destination.key";

fn component_label(key: &str) -> &'static str {
    match key {
        "keys" => "Keys & identity",
        "config" => "Node settings",
        "xites" => "Xites & xite data",
        "transport" => "Onion & I2P address keys",
        _ => "Unknown",
    }
}

fn component_description(key: &str) -> &'static str {
    match key {
        "keys" => "Your master seed and per-xite private keys (private/users.json). This is what recovers your identity. \
                   Mail keys, open conversations and the inbox are never part of a backup.",
        "config" => "The node configuration (private/config.json).",
        "xites" => "All xite content and the served-xites list, so this node serves the same xites again. \
                    Pools of sealed messages (the pool folder of Epix Mail) are left out: the node \
                    fetches them again from other nodes. A backup made by an earlier release \
                    still contains them.",
        "transport" => "The Tor onion-service and I2P destination private keys. Restoring them on \
                        another computer keeps your .onion and .b32.i2p addresses, so the node \
                        continues hosting under the same addresses after a move.",
        _ => "",
    }
}

// --- Manifest -----------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone)]
pub struct Manifest {
    pub format_version: u32,
    pub app: String,
    pub app_version: String,
    /// ISO-8601 UTC creation time.
    pub created: String,
    pub encrypted: bool,
    /// Component key -> what the archive holds for it. Only listed files (and
    /// `data/<address>/` trees for the listed xites) are ever restored.
    pub components: BTreeMap<String, ComponentEntry>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct ComponentEntry {
    /// Data-root-relative file paths with `/` separators.
    pub files: Vec<String>,
    /// For `xites`: the xite addresses whose `data/<address>/` trees are included.
    // Written as `xites`; the legacy `sites` key is still accepted on read, so
    // archives made by older nodes keep restoring.
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "sites")]
    pub xites: Vec<String>,
}

/// One stored backup, as listed on the page.
pub struct BackupInfo {
    pub file_name: String,
    pub size: u64,
    pub manifest: Option<Manifest>,
}

// --- Time helpers (no chrono dependency) --------------------------------------

/// Current UTC time as (`2026-07-22T15:30:00Z`, `20260722-153000`).
fn utc_now_strings() -> (String, String) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (y, mo, d) = crate::timestamp::civil_from_days(secs.div_euclid(86_400));
    let tod = secs.rem_euclid(86_400);
    let (h, mi, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    (
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z"),
        format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}"),
    )
}

fn human_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

// --- Component enumeration ----------------------------------------------------

/// The data-root-relative files a component owns (besides the `xites`
/// component's `data/<address>/` trees). Backups are made from this list, and
/// a restore only takes a manifest-listed file that is on it: the archive's
/// own manifest never decides which files a component may overwrite.
fn component_owned_files(component: &str) -> &'static [&'static str] {
    match component {
        "keys" => &["private/users.json", "private/users_multi.json"],
        "config" => &["private/config.json"],
        // `private/sites.json` is the legacy registry name: still archived
        // when present, so a backup taken before the first start on a new
        // build is complete.
        "xites" => &[
            "private/xites.json",
            "private/sites.json",
            "private/permissions.json",
            "private/filters.json",
        ],
        "transport" => &[ONION_KEY_REL, I2P_KEY_REL],
        _ => &[],
    }
}

/// The real files a component covers right now:
/// `(absolute path, data-root-relative entry name with '/' separators)`.
/// Missing optional files are skipped.
fn component_files(data_root: &Path, component: &str) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for rel in component_owned_files(component) {
        let abs = join_rel(data_root, rel);
        if abs.is_file() {
            out.push((abs, rel.to_string()));
        }
    }
    if component == "xites" {
        for addr in xite_addresses(data_root) {
            let dir = data_root.join("data").join(&addr);
            let prefix = format!("data/{addr}");
            // A pool of sealed records is not backed up: every node of the
            // xite holds the same records and this node fetches them again.
            let pools: Vec<String> = pool_folders(&dir)
                .into_iter()
                .map(|folder| format!("{prefix}/{folder}"))
                .collect();
            collect_files(&dir, &prefix, &pools, &mut out);
        }
    }
    out
}

/// The pool folders the root of the xite in `xite_dir` declares, relative to
/// it (`pool`). Read from the file itself: a backup is made of what is on
/// disk, also for a pool this node does not carry. A root that cannot be
/// read declares none, so the xite is backed up whole.
fn pool_folders(xite_dir: &Path) -> Vec<String> {
    let Ok(raw) = std::fs::read(xite_dir.join("content.json")) else {
        return Vec::new();
    };
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    root.get("pool")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(|pools| pools.values())
        .filter_map(|rule| rule.get("dir").and_then(serde_json::Value::as_str))
        .map(|dir| dir.trim_matches('/').to_string())
        .filter(|dir| {
            !dir.is_empty() && dir.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
        })
        .collect()
}

/// The xite addresses under `data/` (only valid `epix1…` directories count -
/// anything else there is not xite content we can safely restore).
fn xite_addresses(data_root: &Path) -> Vec<String> {
    let mut addrs: Vec<String> = std::fs::read_dir(data_root.join("data"))
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| epix_crypt::is_xite_address(n))
                .collect()
        })
        .unwrap_or_default();
    addrs.sort();
    addrs
}

/// Recursively collect regular files under `dir` as `(abs, "<prefix>/rel")`
/// entries with forward slashes. Symlinks are skipped - a backup must never
/// follow a link out of the data dir. A folder whose entry name is in `skip`
/// is left out with everything below it.
fn collect_files(dir: &Path, prefix: &str, skip: &[String], out: &mut Vec<(PathBuf, String)>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.filter_map(Result::ok) {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        let Ok(name) = entry.file_name().into_string() else { continue };
        let rel = format!("{prefix}/{name}");
        if ft.is_symlink() {
            continue;
        } else if ft.is_dir() {
            if !skip.contains(&rel) {
                collect_files(&path, &rel, skip, out);
            }
        } else if ft.is_file() {
            out.push((path, rel));
        }
    }
}

/// Join a relative entry name onto a base, segment by segment - never trusting
/// separators, and dropping any `.`/`..` segment outright so a hostile name
/// can't climb out even if it slipped past an earlier check.
fn join_rel(base: &Path, rel: &str) -> PathBuf {
    let mut p = base.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty() && *s != "." && *s != "..") {
        p.push(seg);
    }
    p
}

/// Whether a zip entry name is safe and expected: relative, forward slashes
/// only, no `..`/empty segments, and within the whitelist - either a file
/// listed in the manifest's selected components or under a listed xite's
/// `data/<address>/` tree.
fn entry_allowed(name: &str, allowed_files: &[String], allowed_xites: &[String]) -> bool {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    if allowed_files.iter().any(|f| f == name) {
        return true;
    }
    allowed_xites.iter().any(|addr| {
        epix_crypt::is_xite_address(addr)
            && name.strip_prefix(&format!("data/{addr}/")).is_some_and(|rest| !rest.is_empty())
    })
}

/// A backup file name as accepted from a form: must look exactly like a name
/// we generate and exist in `backups/` (no separators, no traversal).
fn safe_backup_name(data_root: &Path, name: &str) -> Option<PathBuf> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.ends_with(".zip")
    {
        return None;
    }
    let path = data_root.join(BACKUPS_DIR).join(name);
    path.is_file().then_some(path)
}

// --- Owner-only files ---------------------------------------------------------

/// Create `dir` (and missing parents) owner-only, tightening it when it already
/// exists. `backups/` and `restore-pending/` hold the master seed, often
/// unencrypted, and sit beside `private/`, so their secrecy must not depend on
/// the data root's own mode. No mode change outside Unix.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

/// Create (or truncate) a file that only the owner can read: archives, staged
/// restore entries and the apply plan.
fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let file = opts.open(path)?;
    // The mode above only applies to a new file; an existing one is tightened.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Make the data root itself owner-only at start: the
/// node's own secret folders are owner-only already, but the xite databases,
/// data/ and logs sit in the root too, and an older build or a hand-made
/// folder may have left it readable by other local users. A root that is the
/// user's home folder or `/` is never changed, only warned about. Returns
/// what was done, for the log.
pub fn secure_data_root(data_root: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(data_root).ok()?.permissions().mode() & 0o777;
        if mode & 0o077 == 0 {
            return None;
        }
        let canonical = std::fs::canonicalize(data_root).unwrap_or_else(|_| data_root.to_path_buf());
        let home = std::env::var_os("HOME").map(PathBuf::from).and_then(|h| std::fs::canonicalize(h).ok());
        if canonical.parent().is_none() || Some(&canonical) == home.as_ref() {
            return Some(format!(
                "The data folder {} can be read by other users (mode {mode:o}); it is your home \
                 folder, so it was left as is. Use a dedicated data folder.",
                data_root.display()
            ));
        }
        return Some(
            match std::fs::set_permissions(data_root, std::fs::Permissions::from_mode(0o700)) {
                Ok(()) => format!(
                    "Made the data folder {} owner-only (was mode {mode:o})",
                    data_root.display()
                ),
                Err(e) => format!(
                    "The data folder {} can be read by other users (mode {mode:o}) and could not \
                     be made owner-only: {e}",
                    data_root.display()
                ),
            },
        );
    }
    #[cfg(not(unix))]
    {
        let _ = data_root;
        None
    }
}

/// Make an existing `backups/` folder owner-only. Called at boot, so archives
/// that older builds left in a umask-mode folder stop being readable by other
/// local users. A missing folder is left missing.
pub fn secure_backups_dir(data_root: &Path) {
    let backups = data_root.join(BACKUPS_DIR);
    if backups.is_dir() {
        if let Err(e) = create_private_dir(&backups) {
            eprintln!("[WARN] Could not make {} owner-only: {e}", backups.display());
        }
    }
}

// --- Create -------------------------------------------------------------------

/// Create a backup archive of `components` under `<data_root>/backups/`.
/// Returns the archive file name. Blocking - run on a blocking thread.
pub fn create_backup(
    data_root: &Path,
    components: &[String],
    password: Option<&str>,
    app_version: &str,
    name_prefix: &str,
) -> Result<String, String> {
    let (iso, compact) = utc_now_strings();
    let mut manifest = Manifest {
        format_version: SUPPORTED_BACKUP_FORMAT,
        app: "epixnet".to_string(),
        app_version: app_version.to_string(),
        created: iso,
        encrypted: password.is_some(),
        components: BTreeMap::new(),
    };
    let mut all_files: Vec<(PathBuf, String)> = Vec::new();
    for comp in COMPONENTS {
        if !components.iter().any(|c| c == comp) {
            continue;
        }
        let files = component_files(data_root, comp);
        // A node without Tor/I2P has no address keys: skip the component
        // rather than record an empty entry, whose restore checkbox (and
        // duplicate-hosting warning) would promise keys the archive lacks.
        if *comp == "transport" && files.is_empty() {
            continue;
        }
        let entry = ComponentEntry {
            files: files
                .iter()
                .map(|(_, rel)| rel.clone())
                .filter(|rel| !rel.starts_with("data/"))
                .collect(),
            xites: if *comp == "xites" { xite_addresses(data_root) } else { Vec::new() },
        };
        manifest.components.insert(comp.to_string(), entry);
        all_files.extend(files);
    }
    if manifest.components.is_empty() {
        return Err("Select at least one thing to back up".to_string());
    }
    if all_files.is_empty() {
        return Err("Nothing to back up yet for the selected items".to_string());
    }

    let backups = data_root.join(BACKUPS_DIR);
    create_private_dir(&backups).map_err(|e| format!("Could not create {}: {e}", backups.display()))?;
    // Pick a free file name (a second backup within the same second gets -2).
    let mut file_name = format!("{name_prefix}-{compact}.zip");
    let mut n = 1;
    while backups.join(&file_name).exists() {
        n += 1;
        file_name = format!("{name_prefix}-{compact}-{n}.zip");
    }
    let part = backups.join(format!(".{file_name}.part"));
    let result = write_archive(&part, &manifest, &all_files, password);
    match result {
        Ok(()) => {
            std::fs::rename(&part, backups.join(&file_name))
                .map_err(|e| format!("Could not finish the backup file: {e}"))?;
            Ok(file_name)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(e)
        }
    }
}

fn write_archive(
    path: &Path,
    manifest: &Manifest,
    files: &[(PathBuf, String)],
    password: Option<&str>,
) -> Result<(), String> {
    let file = create_private_file(path).map_err(|e| format!("Could not create the backup file: {e}"))?;
    let mut zip = zip::ZipWriter::new(std::io::BufWriter::new(file));
    let plain = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    // The manifest stays unencrypted so the page can list an encrypted backup's
    // contents without the password (zip already exposes entry names anyway).
    zip.start_file("manifest.json", plain).map_err(|e| e.to_string())?;
    let manifest_bytes = serde_json::to_vec_pretty(manifest).map_err(|e| e.to_string())?;
    zip.write_all(&manifest_bytes).map_err(|e| e.to_string())?;
    for (abs, rel) in files {
        let mut opts = plain.large_file(true);
        if let Some(pwd) = password {
            opts = opts.with_aes_encryption(zip::AesMode::Aes256, pwd);
        }
        zip.start_file(rel.as_str(), opts).map_err(|e| e.to_string())?;
        let mut f = std::fs::File::open(abs)
            .map_err(|e| format!("Could not read {}: {e}", abs.display()))?;
        std::io::copy(&mut f, &mut zip).map_err(|e| format!("Could not pack {rel}: {e}"))?;
    }
    zip.finish().map_err(|e| e.to_string())?;
    Ok(())
}

// --- List / read --------------------------------------------------------------

/// The stored backups, newest first (by file name, which starts with the
/// timestamp for our generated names).
pub fn list_backups(data_root: &Path) -> Vec<BackupInfo> {
    let mut out: Vec<BackupInfo> = std::fs::read_dir(data_root.join(BACKUPS_DIR))
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| {
                    let name = e.file_name();
                    let name = name.to_string_lossy();
                    name.ends_with(".zip") && !name.starts_with('.')
                })
                .filter_map(|e| {
                    let file_name = e.file_name().into_string().ok()?;
                    let size = e.metadata().ok()?.len();
                    let manifest = read_manifest(&e.path()).ok();
                    Some(BackupInfo { file_name, size, manifest })
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by(|a, b| {
        let key = |i: &BackupInfo| {
            i.manifest.as_ref().map(|m| m.created.clone()).unwrap_or_default()
        };
        key(b).cmp(&key(a)).then_with(|| b.file_name.cmp(&a.file_name))
    });
    out
}

/// Read and validate an archive's manifest (works without the password - the
/// manifest entry is never encrypted).
pub fn read_manifest(path: &Path) -> Result<Manifest, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipArchive::new(std::io::BufReader::new(file))
        .map_err(|e| format!("Not a valid backup archive: {e}"))?;
    let entry = zip
        .by_name("manifest.json")
        .map_err(|e| match e {
            zip::result::ZipError::FileNotFound =>
                "Not an EpixNet backup (no manifest.json)".to_string(),
            zip::result::ZipError::UnsupportedArchive(zip::result::ZipError::PASSWORD_REQUIRED) =>
                "The backup manifest is encrypted. EpixNet backups require an unencrypted manifest.json".to_string(),
            e => format!("Could not read backup manifest: {e}"),
        })?;
    let mut bytes = Vec::new();
    // The manifest is small; cap the read so a hostile archive can't balloon.
    entry
        .take(1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Could not read backup manifest: {e}"))?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|_| "Unreadable backup manifest".to_string())?;
    if manifest.app != "epixnet" {
        return Err("Not an EpixNet backup".to_string());
    }
    Ok(manifest)
}

// --- Restore ------------------------------------------------------------------

/// What `apply_pending_restore` finds in `restore-pending/apply.json`. Written
/// last during staging, so its presence means the staging completed.
#[derive(Serialize, Deserialize)]
struct ApplyPlan {
    source: String,
    components: Vec<String>,
    /// Staged data-root-relative files to move into place.
    files: Vec<String>,
    /// `data/<address>` directories to replace wholesale (delete then move).
    replace_dirs: Vec<String>,
}

/// Stage a restore: verify + decrypt the selected components out of `backup`
/// into `<data_root>/restore-pending/`, to be applied on the next start.
/// Writes an automatic safety backup of the same components too. Blocking.
pub fn stage_restore(
    data_root: &Path,
    backup_path: &Path,
    components: &[String],
    password: Option<&str>,
    app_version: &str,
) -> Result<(), String> {
    let manifest = read_manifest(backup_path)?;
    let selected = validate_restore(&manifest, components, password)?;
    let (allowed_files, allowed_xites) = restore_whitelist(&manifest, &selected);

    let pending = data_root.join(PENDING_DIR);
    // A previous staging (crashed or superseded) is discarded.
    let _ = std::fs::remove_dir_all(&pending);
    create_private_dir(&pending).map_err(|e| e.to_string())?;

    let result = stage_archive(
        backup_path,
        password,
        manifest.encrypted,
        &pending,
        &allowed_files,
        &allowed_xites,
        &selected,
    )
    .and_then(|plan| finalize_staging(data_root, &pending, &plan, app_version, password));
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&pending);
    }
    result
}

/// The restore preconditions: a supported format, a password when the archive
/// needs one, and a selection the archive actually holds. Returns the
/// components to restore.
fn validate_restore(
    manifest: &Manifest,
    components: &[String],
    password: Option<&str>,
) -> Result<Vec<String>, String> {
    if manifest.format_version > SUPPORTED_BACKUP_FORMAT {
        return Err(format!(
            "This backup was created by a newer EpixNet (format {}). Update EpixNet to restore it.",
            manifest.format_version
        ));
    }
    if manifest.encrypted && password.map(str::is_empty).unwrap_or(true) {
        return Err("This backup is encrypted - enter its password".to_string());
    }
    let selected: Vec<String> = components
        .iter()
        .filter(|c| manifest.components.contains_key(*c))
        .cloned()
        .collect();
    if selected.is_empty() {
        return Err("Select at least one thing to restore".to_string());
    }
    Ok(selected)
}

/// What the selection allows out of the archive: the manifest-listed file
/// names that the selected component really owns (a hostile manifest listing
/// `private/users.json` under `xites` gets nothing for it), and the xite
/// addresses whose `data/<address>/` trees may extract.
fn restore_whitelist(manifest: &Manifest, selected: &[String]) -> (Vec<String>, Vec<String>) {
    let mut files = Vec::new();
    for comp in selected {
        let Some(entry) = manifest.components.get(comp) else { continue };
        let owned = component_owned_files(comp);
        files.extend(entry.files.iter().filter(|f| owned.contains(&f.as_str())).cloned());
    }
    let xites = if selected.iter().any(|c| c == "xites") {
        manifest.components.get("xites").map(|e| e.xites.clone()).unwrap_or_default()
    } else {
        Vec::new()
    };
    (files, xites)
}

type BackupArchive = zip::ZipArchive<std::io::BufReader<std::fs::File>>;

/// Extract every whitelisted entry into the staging dir and build the apply
/// plan the next boot executes.
fn stage_archive(
    backup_path: &Path,
    password: Option<&str>,
    encrypted: bool,
    pending: &Path,
    allowed_files: &[String],
    allowed_xites: &[String],
    selected: &[String],
) -> Result<ApplyPlan, String> {
    let file = std::fs::File::open(backup_path).map_err(|e| e.to_string())?;
    let mut zip: BackupArchive = zip::ZipArchive::new(std::io::BufReader::new(file))
        .map_err(|_| "Not a valid backup archive".to_string())?;
    let names: Vec<String> = zip
        .file_names()
        .map(|name| name.map(|name| name.into_owned()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("Invalid backup file name: {e}"))?;
    let mut staged_files = Vec::new();
    for (index, name) in names.into_iter().enumerate() {
        if name == "manifest.json" || !entry_allowed(&name, allowed_files, allowed_xites) {
            continue;
        }
        if stage_entry(&mut zip, index, &name, password, encrypted, pending)? {
            staged_files.push(name);
        }
    }
    if staged_files.is_empty() {
        return Err("The backup holds nothing for the selected items".to_string());
    }
    let replace_dirs = allowed_xites
        .iter()
        .filter(|addr| staged_files.iter().any(|f| f.starts_with(&format!("data/{addr}/"))))
        .map(|addr| format!("data/{addr}"))
        .collect();
    Ok(ApplyPlan {
        source: backup_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        components: selected.to_vec(),
        files: staged_files,
        replace_dirs,
    })
}

/// Decrypt + extract one archive entry into the staging dir. `Ok(false)` means
/// the entry was skipped (a directory or symlink), not staged.
fn stage_entry(
    zip: &mut BackupArchive,
    index: usize,
    name: &str,
    password: Option<&str>,
    encrypted: bool,
    pending: &Path,
) -> Result<bool, String> {
    // ZIP 9 indexes names by their original bytes. Keep the decoded name for
    // path checks, but use its index so legacy CP437 names remain readable.
    let mut entry = match password {
        Some(pwd) => zip.by_index_decrypt(index, pwd.as_bytes()),
        None => zip.by_index(index),
    }
    .map_err(|e| match e {
        zip::result::ZipError::InvalidPassword => "Wrong password".to_string(),
        e => format!("Could not read {name} from the backup: {e}"),
    })?;
    if entry.is_dir() || entry.is_symlink() {
        return Ok(false);
    }
    // Belt and braces on top of entry_allowed.
    if entry.enclosed_name().is_none() {
        return Err(format!("Unsafe path in backup: {name}"));
    }
    let target = join_rel(pending, name);
    if let Some(parent) = target.parent() {
        create_private_dir(parent).map_err(|e| e.to_string())?;
    }
    let mut out = create_private_file(&target).map_err(|e| e.to_string())?;
    std::io::copy(&mut entry, &mut out).map_err(|e| {
        // A wrong AES password usually surfaces here as a failed
        // authentication / corrupt stream error.
        if encrypted {
            "Wrong password or corrupted backup".to_string()
        } else {
            format!("Could not unpack {name}: {e}")
        }
    })?;
    Ok(true)
}

/// Complete a successful staging: write the safety backup, then `apply.json`
/// last - its presence marks the staging as complete.
fn finalize_staging(
    data_root: &Path,
    pending: &Path,
    plan: &ApplyPlan,
    app_version: &str,
    password: Option<&str>,
) -> Result<(), String> {
    // Safety net, made only once the archive proved restorable (a wrong
    // password must not litter the list with safety copies): snapshot the
    // node's current versions of what the restart will overwrite, so a
    // mistaken restore is recoverable from the same page. When the restored
    // archive was encrypted, the safety copy is encrypted with the same
    // password: it holds the same kind of secrets.
    let has_current = plan.components.iter().any(|c| !component_files(data_root, c).is_empty());
    if has_current {
        let password = password.filter(|p| !p.is_empty());
        create_backup(data_root, &plan.components, password, app_version, "pre-restore")
            .map_err(|e| format!("Could not create the safety backup: {e}"))?;
    }
    let bytes = serde_json::to_vec_pretty(plan).map_err(|e| e.to_string())?;
    create_private_file(&pending.join("apply.json"))
        .and_then(|mut f| f.write_all(&bytes))
        .map_err(|e| e.to_string())
}

/// Whether a completed staged restore is waiting for a restart.
pub fn restore_pending(data_root: &Path) -> Option<String> {
    let plan = std::fs::read(data_root.join(PENDING_DIR).join("apply.json")).ok()?;
    let plan: ApplyPlan = serde_json::from_slice(&plan).ok()?;
    Some(plan.source)
}

/// Discard a staged restore.
pub fn cancel_pending_restore(data_root: &Path) {
    let _ = std::fs::remove_dir_all(data_root.join(PENDING_DIR));
}

/// Apply a staged restore. Called at boot, before anything reads the data dir.
/// A `restore-pending/` without `apply.json` is a crashed staging and is just
/// cleaned up.
pub fn apply_pending_restore(data_root: &Path) {
    let pending = data_root.join(PENDING_DIR);
    if !pending.exists() {
        return;
    }
    let plan: Option<ApplyPlan> = std::fs::read(pending.join("apply.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let Some(plan) = plan else {
        eprintln!("[WARN] Discarding an incomplete staged restore at {}", pending.display());
        let _ = std::fs::remove_dir_all(&pending);
        return;
    };
    // Replaced xite trees go away first, so a restored xite holds exactly the
    // backup's files (no stale leftovers merged in).
    for rel in &plan.replace_dirs {
        // Staging only ever plans `data/<address>` trees; anything else in
        // the plan is refused rather than deleted.
        if !rel.strip_prefix("data/").is_some_and(epix_crypt::is_xite_address) {
            eprintln!("[WARN] Restore skipped an unexpected replace entry {rel:?}");
            continue;
        }
        let dir = join_rel(data_root, rel);
        if dir.starts_with(data_root) {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    let mut errors = 0;
    for rel in &plan.files {
        if !place_restored_file(&pending, data_root, rel) {
            errors += 1;
        } else if rel.starts_with("tor/") || rel.starts_with("i2p/") {
            tighten_key_permissions(data_root, rel);
        }
    }
    errors += normalize_legacy_registry(data_root, &plan);
    let _ = std::fs::remove_dir_all(&pending);
    if errors == 0 {
        eprintln!(
            "[INFO] Restored {} item(s) from backup {} ({})",
            plan.files.len(),
            plan.source,
            plan.components.join(", ")
        );
    } else {
        eprintln!(
            "[ERROR] Restore from {} finished with {errors} error(s); check the data dir",
            plan.source
        );
    }
}

/// Owner-only permissions for a restored key file and the directories above
/// it. Zip extraction leaves umask permissions (0644 files, 0755 dirs), but
/// the Arti keystore is owner-only on disk and Arti's fs-mistrust check
/// refuses key material other users could touch; the I2P keys get the same
/// treatment. No-op outside Unix.
fn tighten_key_permissions(data_root: &Path, rel: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let set = |path: &Path, mode: u32| {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        };
        set(&join_rel(data_root, rel), 0o600);
        // Every directory strictly between the data root and the file
        // (tor/, tor/state/, ... - the data root itself stays as-is).
        let mut dir = join_rel(data_root, rel);
        while dir.pop() && dir != data_root {
            set(&dir, 0o700);
        }
    }
    #[cfg(not(unix))]
    let _ = (data_root, rel);
}

/// Move one staged file into its final place. Returns false on failure.
fn place_restored_file(pending: &Path, data_root: &Path, rel: &str) -> bool {
    let from = join_rel(pending, rel);
    let to = join_rel(data_root, rel);
    if let Some(parent) = to.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Windows can't rename over an existing file.
    let _ = std::fs::remove_file(&to);
    // Cross-device staging (unusual, but possible with a symlinked data dir)
    // makes the rename fail: fall back to copy.
    if std::fs::rename(&from, &to).is_ok() || std::fs::copy(&from, &to).is_ok() {
        return true;
    }
    eprintln!("[ERROR] Restore could not place {}", to.display());
    false
}

/// A backup made before the registry rename holds `private/sites.json` and no
/// `private/xites.json`. Normalize at restore time: copy the restored legacy
/// file over xites.json so it is authoritative on the next boot. Without this,
/// a node that already had an xites.json would keep its OWN xite list (the
/// startup migration only runs when xites.json is absent) while the xite data
/// trees were just replaced from the backup. When the archive carried both
/// names, the restored xites.json already won. Returns the number of errors.
fn normalize_legacy_registry(data_root: &Path, plan: &ApplyPlan) -> usize {
    let legacy = "private/sites.json";
    if !plan.files.iter().any(|f| f == legacy)
        || plan.files.iter().any(|f| f == "private/xites.json")
    {
        return 0;
    }
    let from = join_rel(data_root, legacy);
    let to = data_root.join("private").join("xites.json");
    match std::fs::copy(&from, &to) {
        Ok(_) => {
            eprintln!("[INFO] Restored legacy {legacy} as private/xites.json");
            0
        }
        Err(e) => {
            eprintln!("[ERROR] Could not place restored {legacy} as private/xites.json: {e}");
            1
        }
    }
}

// --- CSRF ---------------------------------------------------------------------

/// A per-boot CSRF token for the /Backup forms. A foreign page can make the
/// browser POST here (navigation is allowed through the cross-origin gate),
/// but it cannot read this page to learn the token; a xite iframe can't fetch
/// the page either (the gate blocks /Backup for non-navigation requests).
fn csrf_token() -> &'static str {
    static TOKEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TOKEN.get_or_init(|| {
        let mut bytes = [0u8; 32];
        let _ = getrandom::fill(&mut bytes);
        hex::encode(bytes)
    })
}

// --- HTTP handlers ------------------------------------------------------------

use crate::Ctx;

/// The gates shared by every /Backup route: the page can be disabled like the
/// other admin pages, and never exists on a restricted/read-only node - a
/// public gateway visitor must not be able to download the operator's keys.
async fn backup_gate(state: &AppState) -> Result<PathBuf, Response> {
    if !state.plugin_enabled("UiBackup").await {
        return Err(
            (StatusCode::FORBIDDEN, "The backup page is disabled on this node").into_response()
        );
    }
    if state.ui_restrict().await || state.no_new_xites().await {
        return Err((
            StatusCode::FORBIDDEN,
            "Backup & restore is not available on a restricted node",
        )
            .into_response());
    }
    state.data_root_path().ok_or_else(|| {
        (StatusCode::FORBIDDEN, "This node keeps no data on disk").into_response()
    })
}

fn check_csrf(form: &std::collections::HashMap<String, String>) -> Result<(), Response> {
    if form.get("csrf").map(String::as_str) == Some(csrf_token()) {
        Ok(())
    } else {
        Err((StatusCode::FORBIDDEN, "Invalid or missing form token - reload the page").into_response())
    }
}

fn flash_redirect(ok: bool, msg: &str) -> Response {
    flash_redirect_tab("backup", ok, msg)
}

/// Redirect back to one of the page's tabs with a flash message.
fn flash_redirect_tab(tab: &str, ok: bool, msg: &str) -> Response {
    let kind = if ok { "done" } else { "error" };
    let tab_q = if tab == "restore" { "tab=restore&" } else { "" };
    Redirect::to(&format!("/Backup?{tab_q}{kind}={}", crate::url_encode(msg))).into_response()
}

/// `GET /Backup` - the wizard page; `?restore=<name>` shows the restore step.
pub(crate) async fn serve_backup_page(
    State(ctx): State<Ctx>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let data_root = match backup_gate(&ctx.state).await {
        Ok(root) => root,
        Err(resp) => return resp,
    };
    let theme = ctx.state.theme_class().await;
    let homepage = ctx.state.homepage().await.unwrap_or_default();
    let home = crate::PageHome::of(&ctx.state, &homepage).await;
    let flash = if let Some(msg) = params.get("done") {
        Some((true, msg.clone()))
    } else {
        params.get("error").map(|msg| (false, msg.clone()))
    };
    let root = data_root.clone();
    if let Some(name) = params.get("restore").cloned() {
        // The restore step for one archive.
        let manifest = tokio::task::spawn_blocking(move || {
            safe_backup_name(&root, &name)
                .ok_or_else(|| "No such backup".to_string())
                .and_then(|p| read_manifest(&p))
                .map(|m| (name, m))
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        return match manifest {
            Ok((name, manifest)) => (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                render_restore_page(&name, &manifest, flash, home, &theme),
            )
                .into_response(),
            Err(e) => flash_redirect(false, &e),
        };
    }
    let (backups, pending) =
        tokio::task::spawn_blocking(move || (list_backups(&root), restore_pending(&root)))
            .await
            .unwrap_or((Vec::new(), None));
    let can_restart = ctx.state.can_restart();
    let tab = match params.get("tab").map(String::as_str) {
        Some("restore") => "restore",
        _ => "backup",
    };
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        render_backup_page(tab, &backups, pending.as_deref(), can_restart, flash, home, &theme),
    )
        .into_response()
}

/// `POST /Backup` - the form actions: create / delete / restore / restart /
/// cancel_restore.
pub(crate) async fn backup_post(
    State(ctx): State<Ctx>,
    axum::Form(form): axum::Form<std::collections::HashMap<String, String>>,
) -> Response {
    let data_root = match backup_gate(&ctx.state).await {
        Ok(root) => root,
        Err(resp) => return resp,
    };
    if let Err(resp) = check_csrf(&form) {
        return resp;
    }
    let action = form.get("action").map(String::as_str).unwrap_or("");
    match action {
        "create" => action_create(&ctx, data_root, &form).await,
        "delete" => action_delete(data_root, &form).await,
        "restore" => action_restore(&ctx, data_root, &form).await,
        "cancel_restore" => {
            cancel_pending_restore(&data_root);
            flash_redirect_tab("restore", true, "Staged restore discarded")
        }
        "restart" => {
            ctx.state.push_notification("info", "Restarting...", 5000);
            ctx.state.shutdown(true).await;
            let theme = ctx.state.theme_class().await;
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], render_restarting_page(&theme))
                .into_response()
        }
        _ => Redirect::to("/Backup").into_response(),
    }
}

/// The optional create-form password, validated (length, confirmation).
fn create_password(form: &std::collections::HashMap<String, String>) -> Result<Option<String>, &'static str> {
    let password = form.get("password").map(String::as_str).unwrap_or("");
    let confirm = form.get("password2").map(String::as_str).unwrap_or("");
    if password.is_empty() {
        return Ok(None);
    }
    if password.len() < 8 {
        return Err("The backup password must be at least 8 characters");
    }
    if password != confirm {
        return Err("The passwords do not match");
    }
    Ok(Some(password.to_string()))
}

async fn action_create(
    ctx: &Ctx,
    data_root: PathBuf,
    form: &std::collections::HashMap<String, String>,
) -> Response {
    let components = selected_components(form);
    let password = match create_password(form) {
        Ok(p) => p,
        Err(e) => return flash_redirect(false, e),
    };
    let version = ctx.state.version.clone();
    let result = tokio::task::spawn_blocking(move || {
        create_backup(&data_root, &components, password.as_deref(), &version, "epix-backup")
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match result {
        Ok(name) => flash_redirect(true, &format!("Backup created: {name}")),
        Err(e) => flash_redirect(false, &e),
    }
}

async fn action_delete(
    data_root: PathBuf,
    form: &std::collections::HashMap<String, String>,
) -> Response {
    let name = form.get("name").cloned().unwrap_or_default();
    let result = tokio::task::spawn_blocking(move || {
        let path = safe_backup_name(&data_root, &name).ok_or("No such backup")?;
        std::fs::remove_file(&path).map_err(|e| format!("Could not delete: {e}"))?;
        Ok::<String, String>(name)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match result {
        Ok(name) => flash_redirect(true, &format!("Deleted {name}")),
        Err(e) => flash_redirect(false, &e),
    }
}

async fn action_restore(
    ctx: &Ctx,
    data_root: PathBuf,
    form: &std::collections::HashMap<String, String>,
) -> Response {
    let name = form.get("name").cloned().unwrap_or_default();
    let components = selected_components(form);
    let password = form.get("password").cloned().filter(|p| !p.is_empty());
    let version = ctx.state.version.clone();
    let name_q = name.clone();
    let result = tokio::task::spawn_blocking(move || {
        let path = safe_backup_name(&data_root, &name).ok_or("No such backup")?;
        stage_restore(&data_root, &path, &components, password.as_deref(), &version)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    match result {
        Ok(()) => Redirect::to("/Backup?staged=1").into_response(),
        Err(e) => Redirect::to(&format!(
            "/Backup?restore={}&error={}",
            crate::url_encode(&name_q),
            crate::url_encode(&e)
        ))
        .into_response(),
    }
}

fn selected_components(form: &std::collections::HashMap<String, String>) -> Vec<String> {
    COMPONENTS
        .iter()
        .filter(|c| {
            form.get(&format!("comp_{c}")).map(|v| v == "on" || v == "true").unwrap_or(false)
        })
        .map(ToString::to_string)
        .collect()
}

/// `POST /Backup/Download` - send a stored backup as a browser download. Works
/// from a remote browser too: the bytes ride the same HTTP connection as the
/// UI. A POST (not GET) so the CSRF token never lands in a URL or history.
pub(crate) async fn backup_download(
    State(ctx): State<Ctx>,
    axum::Form(form): axum::Form<std::collections::HashMap<String, String>>,
) -> Response {
    let data_root = match backup_gate(&ctx.state).await {
        Ok(root) => root,
        Err(resp) => return resp,
    };
    if let Err(resp) = check_csrf(&form) {
        return resp;
    }
    let name = form.get("name").cloned().unwrap_or_default();
    let Some(path) = safe_backup_name(&data_root, &name) else {
        return (StatusCode::NOT_FOUND, "No such backup").into_response();
    };
    let file = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(e) => return (StatusCode::NOT_FOUND, format!("Could not open the backup: {e}")).into_response(),
    };
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let stream = tokio_util::io::ReaderStream::new(file);
    let mut resp = axum::body::Body::from_stream(stream).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, "application/zip".parse().unwrap());
    headers.insert(header::CONTENT_LENGTH, len.into());
    if let Ok(v) = format!("attachment; filename=\"{name}\"").parse() {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

/// `POST /Backup/Upload?csrf=<token>` - receive a backup archive from the
/// browser (multipart form), validate it, and store it under `backups/` so it
/// can be restored like a local one. The token rides the query because the
/// body is the multipart stream.
pub(crate) async fn backup_upload(
    State(ctx): State<Ctx>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let data_root = match backup_gate(&ctx.state).await {
        Ok(root) => root,
        Err(resp) => return resp,
    };
    if params.get("csrf").map(String::as_str) != Some(csrf_token()) {
        return (StatusCode::FORBIDDEN, "Invalid or missing form token - reload the page").into_response();
    }
    let backups = data_root.join(BACKUPS_DIR);
    let dir = backups.clone();
    let created = tokio::task::spawn_blocking(move || create_private_dir(&dir))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
    if let Err(e) = created {
        return flash_redirect_tab("restore", false, &format!("Could not create the backups folder: {e}"));
    }
    let (_, compact) = utc_now_strings();
    let part_path = backups.join(format!(".incoming-{compact}.part"));
    let result = match receive_upload(&mut multipart, &part_path).await {
        Ok(()) => accept_upload(&backups, &part_path, &compact).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(final_name) => flash_redirect_tab(
            "restore",
            true,
            &format!("Uploaded {final_name} - pick Restore next to it"),
        ),
        Err(e) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            flash_redirect_tab("restore", false, &e)
        }
    }
}

/// Stream the multipart "file" field to `part_path`. A xites backup can be
/// huge, so chunks go straight to disk.
async fn receive_upload(
    multipart: &mut axum::extract::Multipart,
    part_path: &Path,
) -> Result<(), String> {
    while let Ok(Some(mut field)) = multipart.next_field().await {
        if field.name() != Some("file") {
            continue;
        }
        use tokio::io::AsyncWriteExt;
        // Owner-only: an uploaded archive may hold an unencrypted seed.
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut out = opts
            .open(part_path)
            .await
            .map_err(|e| format!("Could not store the upload: {e}"))?;
        while let Some(chunk) =
            field.chunk().await.map_err(|e| format!("Upload failed: {e}"))?
        {
            out.write_all(&chunk).await.map_err(|e| format!("Could not store the upload: {e}"))?;
        }
        let _ = out.flush().await;
        return Ok(());
    }
    Err("No file received".to_string())
}

/// Validate a finished upload and move it into the stored-backup list under a
/// fresh `uploaded-<ts>.zip` name. It must be a zip with a readable EpixNet
/// manifest (this also rejects wild non-backup zips early).
async fn accept_upload(backups: &Path, part_path: &Path, compact: &str) -> Result<String, String> {
    let part = part_path.to_path_buf();
    tokio::task::spawn_blocking(move || read_manifest(&part))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
        .map_err(|e| format!("Not a usable backup: {e}"))?;
    let mut final_name = format!("uploaded-{compact}.zip");
    let mut n = 1;
    while backups.join(&final_name).exists() {
        n += 1;
        final_name = format!("uploaded-{compact}-{n}.zip");
    }
    tokio::fs::rename(part_path, backups.join(&final_name))
        .await
        .map_err(|e| format!("Could not store the upload: {e}"))?;
    Ok(final_name)
}

// --- Rendering ----------------------------------------------------------------

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Page-specific styles on top of the shared PAGE_CSS tokens.
const BACKUP_CSS: &str = "<style>\
.tabs{display:flex;gap:28px;border-bottom:1px solid var(--epix-border);margin:0 0 20px}\
.tab{display:inline-block;padding:10px 2px 12px;font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:var(--epix-text-mid);text-decoration:none;border-bottom:2px solid transparent;margin-bottom:-1px}\
.tab:hover{color:var(--epix-text)}\
.tab.active{color:var(--epix-accent);border-bottom-color:var(--epix-accent)}\
.backup-row{position:relative;padding:14px 0;border-bottom:1px solid var(--epix-border)}\
.backup-row .title h3{font-size:14px;font-weight:600;margin:0;line-height:1.4;font-family:var(--epix-font-mono);overflow-wrap:anywhere}\
.backup-row .description{font-size:13px;color:var(--epix-text-mid);margin-top:2px}\
.backup-actions{margin-top:8px;display:flex;gap:14px;flex-wrap:wrap;align-items:center}\
.backup-actions form{display:inline}\
.linkbtn{background:none;border:none;padding:6px 0;font:inherit;font-size:13px;font-weight:600;color:var(--epix-link);cursor:pointer;text-decoration:none}\
.linkbtn:hover{text-decoration:underline}\
.linkbtn.danger{color:#F0224B}\
.badge{display:inline-block;font-size:11px;font-weight:600;border:1px solid var(--epix-border-strong);border-radius:5px;padding:1px 7px;margin-left:6px;color:var(--epix-text-mid);vertical-align:1px}\
.pw-row{display:flex;gap:12px;flex-wrap:wrap;margin-top:8px}\
.pw-row .input-text{flex:1;min-width:180px;width:auto}\
.warn-box{padding:12px 16px;border-radius:8px;margin:20px 0;font-size:14px;background:var(--epix-danger-soft);color:var(--epix-ink-soft)}\
.summary{font-size:13px;color:var(--epix-text-mid);margin:0 0 4px}\
.summary b{color:var(--epix-text)}\
.upload-row{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-top:12px}\
.upload-row .button{margin-top:0;height:38px;padding:0 18px;font-size:14px}\
.file-btn{display:inline-flex;align-items:center;height:38px;padding:0 18px;border:1px solid var(--epix-border-strong);border-radius:8px;font-size:14px;font-weight:600;color:var(--epix-text);background:var(--epix-surface-2);cursor:pointer;user-select:none}\
.file-btn:hover{border-color:var(--epix-accent);color:var(--epix-accent)}\
.file-btn:focus-within{outline:2px solid var(--epix-focus);outline-offset:2px}\
.file-btn input{position:absolute;width:1px;height:1px;opacity:0;overflow:hidden;clip:rect(0 0 0 0)}\
.file-name{font-size:13px;color:var(--epix-text-mid);overflow-wrap:anywhere;min-width:0}\
.create-btn{margin-top:20px}\
</style>";

const BACKUP_PAGE_JS: &str = "<script>(function(){\
var all=document.getElementById('comp-all');\
var comps=Array.prototype.slice.call(document.querySelectorAll('input[data-comp]'));\
if(all){\
function sync(){all.checked=comps.every(function(c){return c.checked;});}\
all.addEventListener('change',function(){comps.forEach(function(c){c.checked=all.checked;});});\
comps.forEach(function(c){c.addEventListener('change',sync);});\
sync();\
}\
var form=document.getElementById('create-form');\
if(form){form.addEventListener('submit',function(){\
var b=document.getElementById('create-btn');\
if(b){b.disabled=true;b.textContent='Creating backup\\u2026 this can take a while';}\
});}\
var fi=document.getElementById('file-input');\
if(fi){fi.addEventListener('change',function(){\
var n=document.getElementById('file-name');\
if(n){n.textContent=fi.files.length?fi.files[0].name:'No file chosen';}\
});}\
})();</script>";

fn component_checkbox_row(comp: &str, checked: bool) -> String {
    format!(
        "<div class='plugin'>\
           <div class='title'><h3>{label}</h3>\
             <div class='description'>{descr}</div></div>\
           <label class='value value-right checkbox'>\
             <input type='checkbox' name='comp_{comp}' data-comp='{comp}' {checked}/>\
             <div class='checkbox-skin'></div></label>\
         </div>",
        label = esc(component_label(comp)),
        descr = esc(component_description(comp)),
        checked = if checked { "checked" } else { "" },
    )
}

/// The BACKUP | RESTORE tab bar; `active` is "backup" or "restore".
fn tab_bar(active: &str) -> String {
    let cls = |tab: &str| if tab == active { "tab active" } else { "tab" };
    format!(
        "<div class='tabs'>\
           <a class='{b}' href='/Backup'>Backup</a>\
           <a class='{r}' href='/Backup?tab=restore'>Restore</a>\
         </div>",
        b = cls("backup"),
        r = cls("restore"),
    )
}

fn flash_html(flash: &Option<(bool, String)>) -> String {
    match flash {
        Some((ok, msg)) => format!(
            "<div class='notification notification-{kind}'>{msg}</div>",
            kind = if *ok { "done" } else { "error" },
            msg = esc(msg),
        ),
        None => String::new(),
    }
}

fn manifest_summary(info: &Manifest) -> String {
    let comps: Vec<&str> =
        info.components.keys().map(|k| component_label(k)).collect();
    let lock = if info.encrypted { " \u{1F512}" } else { "" };
    format!(
        "{created} \u{2022} {comps}{lock} \u{2022} EpixNet {version}",
        created = esc(&info.created.replace('T', " ").replace('Z', " UTC")),
        comps = esc(&comps.join(", ")),
        version = esc(&info.app_version),
    )
}

fn render_backup_page(
    tab: &str,
    backups: &[BackupInfo],
    pending_from: Option<&str>,
    can_restart: bool,
    flash: Option<(bool, String)>,
    home: crate::PageHome<'_>,
    theme: &str,
) -> String {
    let csrf = csrf_token();
    let mut body = String::new();
    body.push_str(BACKUP_CSS);
    body.push_str(&tab_bar(tab));
    body.push_str(&flash_html(&flash));
    if tab == "restore" {
        render_restore_tab(&mut body, backups, csrf);
    } else {
        render_create_tab(&mut body, backups, csrf);
    }
    body.push_str(&pending_bar(pending_from, can_restart, csrf));
    body.push_str(BACKUP_PAGE_JS);
    crate::page_shell(
        "Backup & Restore",
        "Backup &amp; Restore",
        "Back up your keys, settings, and xites - and restore them here or on another device.",
        &body,
        home,
        theme,
    )
}

/// The BACKUP tab: the stored-backup list (download/delete) up top, then the
/// create form.
fn render_create_tab(body: &mut String, backups: &[BackupInfo], csrf: &str) {
    // Stored backups (managed here; restoring lives on the Restore tab).
    body.push_str("<h2 class='section-title'>Stored backups</h2>");
    if backups.is_empty() {
        body.push_str(
            "<div class='description' style='padding:12px 0'>No backups yet. \
             Create one below.</div>",
        );
    }
    for info in backups {
        let name = esc(&info.file_name);
        let detail = match &info.manifest {
            Some(m) => format!("{} \u{2022} {}", manifest_summary(m), human_size(info.size)),
            None => format!("Unreadable backup \u{2022} {}", human_size(info.size)),
        };
        let badge = backup_badge(&info.file_name);
        body.push_str(&format!(
            "<div class='backup-row'>\
               <div class='title'><h3>{name}{badge}</h3>\
                 <div class='description'>{detail}</div></div>\
               <div class='backup-actions'>\
                 <form method='post' action='/Backup/Download'>\
                   <input type='hidden' name='csrf' value='{csrf}'>\
                   <input type='hidden' name='name' value='{name}'>\
                   <button class='linkbtn' type='submit'>Download</button>\
                 </form>\
                 <form method='post' action='/Backup' \
                       onsubmit=\"return confirm('Delete this backup?')\">\
                   <input type='hidden' name='csrf' value='{csrf}'>\
                   <input type='hidden' name='action' value='delete'>\
                   <input type='hidden' name='name' value='{name}'>\
                   <button class='linkbtn danger' type='submit'>Delete</button>\
                 </form>\
               </div>\
             </div>",
        ));
    }

    // Create card.
    body.push_str(
        "<h2 class='section-title'>Create a backup</h2>\
         <form method='post' action='/Backup' id='create-form'>",
    );
    body.push_str(&format!(
        "<input type='hidden' name='csrf' value='{csrf}'>\
         <input type='hidden' name='action' value='create'>\
         <div class='config'>\
           <div class='plugin'>\
             <div class='title'><h3>Everything</h3>\
               <div class='description'>Keys, node settings, xites, and your onion &amp; I2P addresses in one archive.</div></div>\
             <label class='value value-right checkbox'>\
               <input type='checkbox' id='comp-all'/>\
               <div class='checkbox-skin'></div></label>\
           </div>"
    ));
    for comp in COMPONENTS {
        // Xites are off by default: a full-content archive of every served
        // xite runs to gigabytes and is rarely what an operator meant when
        // they only wanted keys and settings backed up.
        body.push_str(&component_checkbox_row(comp, *comp != "xites"));
    }
    body.push_str(&format!(
        "</div>\
         <div class='config-item'>\
           <div class='title'><h3>Password <span class='default'>(optional)</span></h3>\
             <div class='description'>Encrypts the backup contents (AES-256). Keep the password safe - \
              without it the backup cannot be restored. File names inside the archive stay visible.</div></div>\
           <div class='pw-row'>\
             <input class='input-text' type='password' name='password' minlength='8' \
                    placeholder='Password' autocomplete='new-password'>\
             <input class='input-text' type='password' name='password2' minlength='8' \
                    placeholder='Repeat password' autocomplete='new-password'>\
           </div>\
         </div>\
         <button class='button button-submit create-btn' id='create-btn' type='submit'>Create backup</button>\
         <div class='description' style='margin-top:8px'>The backup is saved on this device, in the \
          <b>backups</b> folder of the data directory. Download it above to keep a copy somewhere safe.</div>\
         </form>"
    ));
}

/// The RESTORE tab: pick a stored backup to restore, or upload one.
fn render_restore_tab(body: &mut String, backups: &[BackupInfo], csrf: &str) {
    body.push_str("<h2 class='section-title'>Restore a stored backup</h2>");
    let restorable: Vec<&BackupInfo> = backups.iter().filter(|b| b.manifest.is_some()).collect();
    if restorable.is_empty() {
        body.push_str(
            "<div class='description' style='padding:12px 0'>No backups on this device yet. \
             Create one on the Backup tab, or upload one below.</div>",
        );
    }
    for info in restorable {
        let name = esc(&info.file_name);
        let detail = match &info.manifest {
            Some(m) => format!("{} \u{2022} {}", manifest_summary(m), human_size(info.size)),
            None => String::new(),
        };
        let badge = backup_badge(&info.file_name);
        body.push_str(&format!(
            "<div class='backup-row'>\
               <div class='title'><h3>{name}{badge}</h3>\
                 <div class='description'>{detail}</div></div>\
               <div class='backup-actions'>\
                 <a class='linkbtn' href='/Backup?restore={q}'>Restore</a>\
               </div>\
             </div>",
            q = crate::url_encode(&info.file_name),
        ));
    }

    body.push_str(&format!(
        "<h2 class='section-title'>Restore from another device</h2>\
         <div class='description'>Upload a backup file created on another device. \
          It appears in the list above, ready to restore.</div>\
         <form method='post' action='/Backup/Upload?csrf={csrf}' enctype='multipart/form-data'>\
           <div class='upload-row'>\
             <label class='file-btn'>Choose backup file\u{2026}\
               <input type='file' id='file-input' name='file' accept='.zip,application/zip' required>\
             </label>\
             <span class='file-name' id='file-name'>No file chosen</span>\
             <button class='button' type='submit'>Upload backup</button>\
           </div>\
         </form>"
    ));
}

fn backup_badge(file_name: &str) -> &'static str {
    if file_name.starts_with("uploaded-") {
        "<span class='badge'>uploaded</span>"
    } else if file_name.starts_with("pre-restore-") {
        "<span class='badge'>safety copy</span>"
    } else {
        ""
    }
}

/// The fixed bottom bar shown while a staged restore waits for a restart.
fn pending_bar(pending_from: Option<&str>, can_restart: bool, csrf: &str) -> String {
    let mut body = String::new();
    if let Some(source) = pending_from {
        let (title, button) = if can_restart {
            (
                format!("A restore from {} is staged and applies on restart", esc(source)),
                format!(
                    "<form method='post' action='/Backup' style='display:inline'>\
                       <input type='hidden' name='csrf' value='{csrf}'>\
                       <input type='hidden' name='action' value='restart'>\
                       <button class='button button-submit' type='submit'>Restart EpixNet</button>\
                     </form>"
                ),
            )
        } else {
            (
                format!(
                    "A restore from {} is staged - close and reopen the app to apply it",
                    esc(source)
                ),
                String::new(),
            )
        };
        body.push_str(&format!(
            "<div class='bottom bottom-restart visible'>\
               <div class='bottom-content'>\
                 <div class='title'>{title} \u{2022} \
                   <form method='post' action='/Backup' style='display:inline'>\
                     <input type='hidden' name='csrf' value='{csrf}'>\
                     <input type='hidden' name='action' value='cancel_restore'>\
                     <button class='linkbtn' type='submit'>cancel</button>\
                   </form></div>\
                 {button}\
               </div>\
             </div>"
        ));
    }
    body
}

fn render_restore_page(
    name: &str,
    manifest: &Manifest,
    flash: Option<(bool, String)>,
    home: crate::PageHome<'_>,
    theme: &str,
) -> String {
    let csrf = csrf_token();
    let mut body = String::new();
    body.push_str(BACKUP_CSS);
    body.push_str(&tab_bar("restore"));
    body.push_str(&flash_html(&flash));
    body.push_str(&format!(
        "<p class='summary'>Backup <b>{name}</b></p>\
         <p class='summary'>{summary}</p>",
        name = esc(name),
        summary = manifest_summary(manifest),
    ));
    if manifest.format_version > SUPPORTED_BACKUP_FORMAT {
        body.push_str(&format!(
            "<div class='warn-box'>This backup was created by a newer EpixNet \
             (format {}). Update EpixNet to restore it.</div>\
             <a class='button' href='/Backup?tab=restore'>Back</a>",
            manifest.format_version
        ));
        return crate::page_shell("Restore backup", "Restore backup", "", &body, home, theme);
    }
    body.push_str(&format!(
        "<form method='post' action='/Backup'>\
           <input type='hidden' name='csrf' value='{csrf}'>\
           <input type='hidden' name='action' value='restore'>\
           <input type='hidden' name='name' value='{name}'>\
           <h2 class='section-title'>What to restore</h2>\
           <div class='config'>",
        name = esc(name),
    ));
    for comp in COMPONENTS {
        let Some(entry) = manifest.components.get(*comp) else { continue };
        let extra = if *comp == "xites" && !entry.xites.is_empty() {
            format!(" This backup holds {} xite(s).", entry.xites.len())
        } else {
            String::new()
        };
        body.push_str(&format!(
            "<div class='plugin'>\
               <div class='title'><h3>{label}</h3>\
                 <div class='description'>{descr}{extra}</div></div>\
               <label class='value value-right checkbox'>\
                 <input type='checkbox' name='comp_{comp}' checked/>\
                 <div class='checkbox-skin'></div></label>\
             </div>",
            label = esc(component_label(comp)),
            descr = esc(component_description(comp)),
            extra = esc(&extra),
        ));
    }
    body.push_str("</div>");
    // Restoring address keys onto a second machine while the first still runs
    // means two nodes publishing the same .onion / .b32.i2p address - their
    // descriptors overwrite each other and the address flaps or goes dark.
    if manifest.components.get("transport").is_some_and(|e| !e.files.is_empty()) {
        body.push_str(
            "<div class='warn-box'><b>This backup contains your onion &amp; I2P address \
             keys.</b> Before restarting with them restored, make sure the node they came \
             from is offline. Two nodes announcing the same .onion or .b32.i2p address \
             fight over it: peers reach one or the other unpredictably, and the address \
             can effectively go dark until one of the nodes stops. Move the address, \
             don't share it.</div>",
        );
    }
    // Mail keys and sessions are in no backup, so a restored identity starts
    // with new ones. The user is told what that costs and may go ahead.
    if manifest.components.get("keys").is_some_and(|e| !e.files.is_empty()) {
        body.push_str(
            "<div class='warn-box'><b>This backup contains your identity keys, but no mail \
             keys.</b> After the restore this computer makes new mail keys. A message that \
             started a conversation and was not opened yet on the computer the backup came \
             from cannot be opened here. If that computer is still in use, do not restore \
             the keys here: link this computer to your xID as a new device instead. Two \
             computers that hold the same identity keys take mail from each other. Mail of \
             an identity that is not in the backup is removed from this computer.</div>",
        );
    }
    if manifest.encrypted {
        body.push_str(
            "<div class='config-item'>\
               <div class='title'><h3>Password</h3>\
                 <div class='description'>This backup is encrypted - enter the password it was created with.</div></div>\
               <div class='pw-row'>\
                 <input class='input-text' type='password' name='password' required \
                        placeholder='Backup password' autocomplete='off'>\
               </div>\
             </div>",
        );
    }
    body.push_str(
        "<div class='warn-box'><b>This overwrites the selected data on this node.</b> \
         A safety backup of the current data is created first, so you can undo from this page. ",
    );
    if manifest.encrypted {
        body.push_str("The safety backup is encrypted with the same password as this backup. ");
    }
    body.push_str(
        "The restore applies after EpixNet restarts.</div>\
         <button class='button button-submit' type='submit'>Restore</button> \
         <a class='linkbtn' href='/Backup?tab=restore' style='margin-left:14px'>Cancel</a>\
         </form>",
    );
    crate::page_shell("Restore backup", "Restore backup", "", &body, home, theme)
}

/// The page shown after the restart button (mirrors the Config page's), polling
/// until the node answers again, then returning to /Backup.
fn render_restarting_page(theme: &str) -> String {
    let body = "<meta http-equiv='refresh' content='6;url=/Backup'>\
        <p class='sub'>EpixNet is restarting and applying the restore. This page returns to \
        Backup &amp; Restore when the node is back - if it does not, reload it manually.</p>\
        <script>(function(){\
        var tries=0;\
        var timer=setInterval(function(){\
        tries++;\
        if(tries<3){return;}\
        if(tries>60){clearInterval(timer);return;}\
        fetch('/Backup',{cache:'no-store'}).then(function(r){\
        if(r.ok){clearInterval(timer);location.replace('/Backup?done=Restore%20applied');}\
        }).catch(function(){});\
        },1000);\
        })();</script>";
    crate::page_shell("Restarting", "Restarting EpixNet", "", body, crate::PageHome::default(), theme)
}

// --- Tests --------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch data root with an identity, config, and one xite.
    fn scratch_root() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("private")).unwrap();
        std::fs::write(root.join("private/users.json"), b"{\"seed\":\"secret\"}").unwrap();
        std::fs::write(root.join("private/config.json"), b"{\"language\":\"en\"}").unwrap();
        std::fs::write(root.join("private/sites.json"), b"{}").unwrap();
        let addr = test_addr();
        let xite = root.join("data").join(&addr);
        std::fs::create_dir_all(xite.join("sub")).unwrap();
        std::fs::write(xite.join("content.json"), b"{}").unwrap();
        std::fs::write(xite.join("sub/index.html"), b"<html>").unwrap();
        // Stuff that must never end up in a backup:
        std::fs::create_dir_all(root.join("tor")).unwrap();
        std::fs::write(root.join("tor/state"), b"x").unwrap();
        std::fs::write(root.join("content.db"), b"db").unwrap();
        std::fs::create_dir_all(root.join("backups")).unwrap();
        std::fs::write(root.join("backups/old.zip"), b"not-a-zip").unwrap();
        dir
    }

    /// A syntactically valid epix1 address for tests.
    fn test_addr() -> String {
        let mut user = epix_user::User::generate();
        let (addr, _key) = user.generate_new_identity_address().unwrap();
        addr
    }

    fn all_components() -> Vec<String> {
        COMPONENTS.iter().map(ToString::to_string).collect()
    }

    fn write_manifest_fixture(path: &Path, name: &str, encrypted: bool) {
        let file = std::fs::File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let mut options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        if encrypted {
            options = options.with_aes_encryption(zip::AesMode::Aes256, "fixture-password");
        }
        zip.start_file(name, options).unwrap();
        zip.write_all(br#"{"format_version":1,"app":"epixnet","app_version":"0.5.24","created":"2026-10-27T00:00:00Z","encrypted":false,"components":{}}"#).unwrap();
        zip.finish().unwrap();
    }

    /// A pool of sealed records is left out of a backup: every node of the
    /// xite holds the same records, and the node fetches them again. The
    /// private files of channels (mail keys, open conversations, the inbox)
    /// are in no component at all.
    #[test]
    fn a_backup_holds_no_pool_folder_and_no_channel_file() {
        let dir = scratch_root();
        let root = dir.path();
        let addr = xite_addresses(root).remove(0);
        let xite = root.join("data").join(&addr);
        std::fs::write(
            xite.join("content.json"),
            br#"{"pool":{"channels":{"dir":"pool"},"other":{"dir":"/deep/records/"},"bad":{"dir":7},"up":{"dir":"../sub"}}}"#,
        )
        .unwrap();
        for file in ["pool/w2971/00.json", "pool/w2972/0f.json", "deep/records/w1/00.json"] {
            std::fs::create_dir_all(xite.join(file).parent().unwrap()).unwrap();
            std::fs::write(xite.join(file), b"{}").unwrap();
        }
        // Not a declared pool folder: kept, whatever it is called.
        for file in ["deep/notes.txt", "pool.txt", "sub/pool/readme.txt"] {
            std::fs::create_dir_all(xite.join(file).parent().unwrap()).unwrap();
            std::fs::write(xite.join(file), b"kept").unwrap();
        }
        std::fs::create_dir_all(root.join("private/channels/old-pool")).unwrap();
        for file in ["identity.db", "identity.db-wal", "unclaimed.db", "old-pool/00.json"] {
            std::fs::write(root.join("private/channels").join(file), b"secret").unwrap();
        }
        std::fs::write(root.join("private/channels.db.pre-split"), b"secret").unwrap();

        let mut names: Vec<String> = COMPONENTS
            .iter()
            .flat_map(|component| component_files(root, component))
            .map(|(_, name)| name)
            .collect();
        names.sort();
        let of_xite = |name: &str| format!("data/{addr}/{name}");
        for kept in ["content.json", "sub/index.html", "deep/notes.txt", "pool.txt", "sub/pool/readme.txt"] {
            assert!(names.contains(&of_xite(kept)), "{kept} is missing from {names:?}");
        }
        assert!(
            !names.iter().any(|name| name.contains("/pool/w") || name.contains("/deep/records/")),
            "a pool folder is in the backup: {names:?}"
        );
        assert!(
            !names.iter().any(|name| name.contains("channels")),
            "a private channel file is in the backup: {names:?}"
        );

        // An xite whose root cannot be read is backed up whole.
        std::fs::write(xite.join("content.json"), b"not json").unwrap();
        let names: Vec<String> =
            component_files(root, "xites").into_iter().map(|(_, name)| name).collect();
        assert!(names.contains(&of_xite("pool/w2971/00.json")));
    }

    #[test]
    fn manifest_reader_requires_a_root_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested.zip");
        write_manifest_fixture(&path, "backup/manifest.json", false);

        assert_eq!(read_manifest(&path).err().unwrap(), "Not an EpixNet backup (no manifest.json)");
    }

    #[test]
    fn manifest_reader_identifies_an_encrypted_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("encrypted.zip");
        write_manifest_fixture(&path, "manifest.json", true);

        let err = read_manifest(&path).err().unwrap();
        assert!(err.contains("manifest is encrypted"), "unexpected error: {err}");
        assert!(!err.contains("no manifest.json"));
    }

    #[test]
    fn manifest_reader_reports_unsupported_compression() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unsupported.zip");
        write_manifest_fixture(&path, "manifest.json", false);
        let mut bytes = std::fs::read(&path).unwrap();
        // Zstandard is not enabled for backups. Change both header methods
        // without changing the entry name or its offsets.
        bytes[8..10].copy_from_slice(&93u16.to_le_bytes());
        let central = bytes.windows(4).position(|part| part == b"PK\x01\x02").unwrap();
        bytes[central + 10..central + 12].copy_from_slice(&93u16.to_le_bytes());
        std::fs::write(&path, bytes).unwrap();

        let err = read_manifest(&path).err().unwrap();
        assert!(err.contains("Could not read backup manifest"), "unexpected error: {err}");
        assert!(err.contains("compression method not supported: 93"), "unexpected error: {err}");
        assert!(!err.contains("no manifest.json"));
    }

    #[test]
    fn manifest_reader_reports_a_damaged_local_header() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("damaged-header.zip");
        write_manifest_fixture(&path, "manifest.json", false);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[0] = b'X';
        std::fs::write(&path, bytes).unwrap();

        let err = read_manifest(&path).err().unwrap();
        assert!(err.contains("Could not read backup manifest"), "unexpected error: {err}");
        assert!(err.contains("Invalid local file header"), "unexpected error: {err}");
        assert!(!err.contains("no manifest.json"));
    }

    #[test]
    fn manifest_reader_identifies_a_checksum_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("damaged-data.zip");
        write_manifest_fixture(&path, "manifest.json", false);
        let mut bytes = std::fs::read(&path).unwrap();
        let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
        bytes[30 + name_len + extra_len] ^= 1;
        std::fs::write(&path, bytes).unwrap();

        let err = read_manifest(&path).err().unwrap();
        assert!(err.contains("Could not read backup manifest"), "unexpected error: {err}");
        assert!(err.contains("checksum"), "unexpected error: {err}");
    }

    #[test]
    fn create_list_roundtrip_and_exclusions() {
        let dir = scratch_root();
        let root = dir.path();
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        assert!(name.starts_with("epix-backup-") && name.ends_with(".zip"));

        let backups = list_backups(root);
        // old.zip is unreadable but listed; ours parses.
        let ours = backups.iter().find(|b| b.file_name == name).unwrap();
        let m = ours.manifest.as_ref().unwrap();
        assert_eq!(m.format_version, SUPPORTED_BACKUP_FORMAT);
        assert!(!m.encrypted);
        assert_eq!(m.components.len(), 3);
        assert_eq!(m.components["xites"].xites.len(), 1);

        // No caches, no backups dir, forward slashes only.
        let f = std::fs::File::open(root.join("backups").join(&name)).unwrap();
        let mut zip = zip::ZipArchive::new(f).unwrap();
        let names: Vec<String> = zip.file_names().map(|name| name.unwrap().into_owned()).collect();
        assert!(names.iter().all(|n| !n.contains('\\')));
        assert!(names.iter().all(|n| !n.starts_with("backups/")));
        assert!(names.iter().all(|n| !n.starts_with("tor/")));
        assert!(!names.iter().any(|n| n == "content.db"));
        assert!(names.iter().any(|n| n == "private/users.json"));
        assert!(names.iter().any(|n| n.starts_with("data/") && n.ends_with("sub/index.html")));
        // Manifest is entry 0 (readable first even when streaming).
        assert_eq!(zip.by_index(0).unwrap().name().unwrap(), "manifest.json");
    }

    #[test]
    fn selective_backup_only_holds_selected() {
        let dir = scratch_root();
        let root = dir.path();
        let name =
            create_backup(root, &["keys".to_string()], None, "0.9", "epix-backup").unwrap();
        let f = std::fs::File::open(root.join("backups").join(&name)).unwrap();
        let zip = zip::ZipArchive::new(f).unwrap();
        let names: Vec<String> = zip.file_names().map(|name| name.unwrap().into_owned()).collect();
        assert_eq!(names.len(), 2); // manifest + users.json
        assert!(names.iter().any(|name| name == "private/users.json"));
    }

    #[test]
    fn restore_preserves_unicode_file_names() {
        let dir = scratch_root();
        let root = dir.path();
        let xite = std::fs::read_dir(root.join("data")).unwrap().next().unwrap().unwrap();
        let path = xite.path().join("sub/café.txt");
        std::fs::write(&path, b"unicode filename").unwrap();
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        stage_restore(root, &root.join("backups").join(name), &all_components(), None, "0.9").unwrap();
        let staged = root.join(PENDING_DIR).join(path.strip_prefix(root).unwrap());
        assert_eq!(std::fs::read(staged).unwrap(), b"unicode filename");
    }

    #[test]
    fn restore_preserves_legacy_cp437_file_names() {
        let dir = scratch_root();
        let root = dir.path();
        let xite = std::fs::read_dir(root.join("data")).unwrap().next().unwrap().unwrap();
        std::fs::write(xite.path().join("sub/caf_.txt"), b"legacy filename").unwrap();
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        let path = root.join("backups").join(name);

        // Replace the ASCII placeholder in both headers with CP437 e-acute.
        // Both names have eight bytes, so offsets and lengths stay unchanged.
        let mut bytes = std::fs::read(&path).unwrap();
        let offsets: Vec<_> = bytes.windows(b"caf_.txt".len())
            .enumerate().filter_map(|(i, part)| (part == b"caf_.txt").then_some(i))
            .collect();
        assert_eq!(offsets.len(), 2);
        for offset in offsets {
            bytes[offset + 3] = 0x82;
        }
        std::fs::write(&path, bytes).unwrap();

        stage_restore(root, &path, &all_components(), None, "0.9").unwrap();
        let staged = root.join(PENDING_DIR).join(xite.path().strip_prefix(root).unwrap()).join("sub/café.txt");
        assert_eq!(std::fs::read(staged).unwrap(), b"legacy filename");
    }

    #[test]
    fn encrypted_roundtrip_and_wrong_password() {
        let dir = scratch_root();
        let root = dir.path();
        let name =
            create_backup(root, &all_components(), Some("hunter2hunter2"), "0.9", "epix-backup")
                .unwrap();
        let path = root.join("backups").join(&name);
        // Manifest readable without the password.
        let m = read_manifest(&path).unwrap();
        assert!(m.encrypted);

        // Wrong password: refused, nothing staged.
        let err = stage_restore(root, &path, &all_components(), Some("wrong-password"), "0.9")
            .unwrap_err();
        assert!(err.to_lowercase().contains("password"), "unexpected error: {err}");
        assert!(restore_pending(root).is_none());
        // A failed attempt must not leave a stray safety backup behind.
        assert!(!list_backups(root).iter().any(|b| b.file_name.starts_with("pre-restore-")));

        // Right password: staged.
        stage_restore(root, &path, &all_components(), Some("hunter2hunter2"), "0.9").unwrap();
        assert!(restore_pending(root).is_some());
        let staged = root.join(PENDING_DIR).join("private/users.json");
        assert_eq!(std::fs::read(staged).unwrap(), b"{\"seed\":\"secret\"}");
    }

    #[test]
    fn restore_missing_password_refused() {
        let dir = scratch_root();
        let root = dir.path();
        let name =
            create_backup(root, &all_components(), Some("hunter2hunter2"), "0.9", "epix-backup")
                .unwrap();
        let path = root.join("backups").join(&name);
        let err = stage_restore(root, &path, &all_components(), None, "0.9").unwrap_err();
        assert!(err.contains("encrypted"));
    }

    #[test]
    fn newer_format_refused() {
        let dir = scratch_root();
        let root = dir.path();
        let path = root.join("backups/future.zip");
        let f = std::fs::File::create(&path).unwrap();
        let mut zip = zip::ZipWriter::new(f);
        zip.start_file("manifest.json", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(
            format!(
                "{{\"format_version\":{},\"app\":\"epixnet\",\"app_version\":\"9.9\",\
                 \"created\":\"2099-01-01T00:00:00Z\",\"encrypted\":false,\"components\":{{}}}}",
                SUPPORTED_BACKUP_FORMAT + 1
            )
            .as_bytes(),
        )
        .unwrap();
        zip.finish().unwrap();
        let err = stage_restore(root, &path, &all_components(), None, "0.9").unwrap_err();
        assert!(err.contains("newer EpixNet"), "unexpected error: {err}");
    }

    #[test]
    fn malicious_entries_never_staged() {
        let dir = scratch_root();
        let root = dir.path();
        let addr = xite_addresses(root).remove(0);
        let path = root.join("backups/evil.zip");
        let f = std::fs::File::create(&path).unwrap();
        let mut zip = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        zip.start_file("manifest.json", opts).unwrap();
        zip.write_all(
            format!(
                "{{\"format_version\":1,\"app\":\"epixnet\",\"app_version\":\"0.9\",\
                 \"created\":\"2026-01-01T00:00:00Z\",\"encrypted\":false,\"components\":{{\
                 \"keys\":{{\"files\":[\"private/users.json\"]}},\
                 \"xites\":{{\"files\":[],\"xites\":[\"{addr}\"]}}}}}}"
            )
            .as_bytes(),
        )
        .unwrap();
        // Hostile entries: traversal, absolute, backslash, not-in-manifest.
        for name in [
            "../evil.txt",
            "/etc/evil",
            "private\\..\\evil",
            "private/other.json",
            &format!("data/{addr}/../../escape"),
        ] {
            zip.start_file(name.to_string(), opts).unwrap();
            zip.write_all(b"evil").unwrap();
        }
        // One legitimate entry so staging has something valid.
        zip.start_file("private/users.json", opts).unwrap();
        zip.write_all(b"{\"seed\":\"restored\"}").unwrap();
        zip.start_file(format!("data/{addr}/ok.txt"), opts).unwrap();
        zip.write_all(b"ok").unwrap();
        zip.finish().unwrap();

        stage_restore(root, &path, &all_components(), None, "0.9").unwrap();
        let pending = root.join(PENDING_DIR);
        // Only the whitelisted entries got staged; the hostile ones are absent
        // everywhere (and nothing escaped the staging dir).
        assert!(pending.join("private/users.json").is_file());
        assert!(pending.join(format!("data/{addr}/ok.txt")).is_file());
        assert!(!pending.join("private/other.json").exists());
        assert!(!root.join("evil.txt").exists());
        assert!(!dir.path().parent().unwrap().join("evil.txt").exists());
        assert!(!pending.join("escape").exists());
    }

    #[test]
    fn stage_and_apply_roundtrip() {
        let dir = scratch_root();
        let root = dir.path();
        let addr = xite_addresses(root).remove(0);
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        let path = root.join("backups").join(&name);

        // Simulate later local changes that the restore must roll back.
        std::fs::write(root.join("private/users.json"), b"{\"seed\":\"changed\"}").unwrap();
        std::fs::write(root.join("data").join(&addr).join("stale.txt"), b"stale").unwrap();

        stage_restore(root, &path, &all_components(), None, "0.9").unwrap();
        // A safety backup of the current state was written.
        assert!(list_backups(root).iter().any(|b| b.file_name.starts_with("pre-restore-")));

        apply_pending_restore(root);
        assert_eq!(
            std::fs::read(root.join("private/users.json")).unwrap(),
            b"{\"seed\":\"secret\"}"
        );
        // The xite dir was replaced wholesale: stale file gone, backup files in.
        assert!(!root.join("data").join(&addr).join("stale.txt").exists());
        assert!(root.join("data").join(&addr).join("sub/index.html").is_file());
        // Staging dir cleaned up.
        assert!(!root.join(PENDING_DIR).exists());
        assert!(restore_pending(root).is_none());
    }

    /// Write address keys into a scratch profile (Arti keystore layout + I2P
    /// destination), returning their absolute paths.
    fn write_address_keys(root: &Path) -> (PathBuf, PathBuf) {
        // scratch_root plants `tor/state` as a file (its "never in a backup"
        // fixture); the real layout has it as the Arti state DIRECTORY.
        let _ = std::fs::remove_file(root.join("tor/state"));
        let onion = join_rel(root, ONION_KEY_REL);
        std::fs::create_dir_all(onion.parent().unwrap()).unwrap();
        std::fs::write(&onion, b"onion-identity").unwrap();
        let i2p = join_rel(root, I2P_KEY_REL);
        std::fs::create_dir_all(i2p.parent().unwrap()).unwrap();
        std::fs::write(&i2p, b"dest\nprivkey").unwrap();
        (onion, i2p)
    }

    #[test]
    fn transport_component_backs_up_and_restores_the_address_keys() {
        let dir = scratch_root();
        let root = dir.path();
        let (onion, i2p) = write_address_keys(root);
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        let path = root.join("backups").join(&name);

        // The move-to-a-new-server case: the keys are different (fresh install
        // minted its own) and must come back as the backup's.
        std::fs::write(&onion, b"fresh-machine-key").unwrap();
        std::fs::remove_file(&i2p).unwrap();

        stage_restore(root, &path, &all_components(), None, "0.9").unwrap();
        apply_pending_restore(root);

        assert_eq!(std::fs::read(&onion).unwrap(), b"onion-identity");
        assert_eq!(std::fs::read(&i2p).unwrap(), b"dest\nprivkey");
        // Restored key material is owner-only again (Arti's fs-mistrust
        // refuses key files other users could touch); so is the dir chain.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&onion), 0o600);
            assert_eq!(mode(&i2p), 0o600);
            assert_eq!(mode(onion.parent().unwrap()), 0o700);
            assert_eq!(mode(&root.join("tor")), 0o700);
        }
    }

    #[test]
    fn transport_component_is_skipped_when_the_node_has_no_address_keys() {
        // Tor/I2P disabled: an "Everything" backup must not record an empty
        // transport entry (its restore checkbox and duplicate-hosting warning
        // would promise keys the archive does not hold).
        let dir = scratch_root();
        let root = dir.path();
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        let manifest = read_manifest(&root.join("backups").join(&name)).unwrap();
        assert!(!manifest.components.contains_key("transport"));
        assert!(manifest.components.contains_key("keys"));
    }

    #[test]
    fn restore_page_warns_about_duplicate_address_hosting() {
        let dir = scratch_root();
        let root = dir.path();
        write_address_keys(root);
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        let manifest = read_manifest(&root.join("backups").join(&name)).unwrap();
        let page = render_restore_page(&name, &manifest, None, crate::PageHome::default(), "dark");
        assert!(page.contains("Onion &amp; I2P address keys"), "component row present");
        assert!(
            page.contains("make sure the node they came from is offline"),
            "duplicate-hosting warning shown"
        );

        // Without the keys the backup has no transport entry - no checkbox,
        // no warning.
        let dir2 = scratch_root();
        let root2 = dir2.path();
        let name2 = create_backup(root2, &all_components(), None, "0.9", "epix-backup").unwrap();
        let manifest2 = read_manifest(&root2.join("backups").join(&name2)).unwrap();
        let page2 = render_restore_page(&name2, &manifest2, None, crate::PageHome::default(), "dark");
        assert!(!page2.contains("Onion &amp; I2P address keys"));
        assert!(!page2.contains("make sure the node they came from is offline"));
    }

    /// A backup with identity keys holds no mail keys: the restore page says
    /// what that costs before the user goes ahead. A backup without identity
    /// keys has nothing to warn about.
    #[test]
    fn restore_page_warns_that_identity_keys_come_without_mail_keys() {
        let dir = scratch_root();
        let root = dir.path();
        let with_keys = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        let manifest = read_manifest(&root.join("backups").join(&with_keys)).unwrap();
        let page = render_restore_page(&with_keys, &manifest, None, crate::PageHome::default(), "dark");
        assert!(page.contains("no mail keys"), "the warning is missing");
        assert!(page.contains("link this computer to your xID as a new device"));
        assert!(page.contains("the pool folder of Epix Mail"), "the xites row says what is left out");

        let only_config = vec!["config".to_string()];
        let without = create_backup(root, &only_config, None, "0.9", "epix-backup").unwrap();
        let manifest = read_manifest(&root.join("backups").join(&without)).unwrap();
        let page = render_restore_page(&without, &manifest, None, crate::PageHome::default(), "dark");
        assert!(!page.contains("no mail keys"));
    }

    #[test]
    fn restoring_a_legacy_backup_normalizes_the_registry_to_xites_json() {
        // A backup from before the registry rename holds private/sites.json
        // and no xites.json. Restoring it onto a node that ALREADY has an
        // xites.json must make the backup's registry authoritative - the
        // startup migration alone would skip it (xites.json exists) and the
        // node would keep its own xite list over freshly restored xite data.
        let dir = scratch_root();
        let root = dir.path();
        std::fs::write(root.join("private/sites.json"), b"{\"backup\":\"registry\"}").unwrap();
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        let path = root.join("backups").join(&name);

        // The node has since migrated and diverged: xites.json is the live
        // registry, and the legacy file was left behind at its old content.
        std::fs::write(root.join("private/xites.json"), b"{\"current\":\"registry\"}").unwrap();
        std::fs::write(root.join("private/sites.json"), b"{\"stale\":\"legacy\"}").unwrap();

        stage_restore(root, &path, &all_components(), None, "0.9").unwrap();
        apply_pending_restore(root);

        // The restored legacy registry landed under BOTH names: its own, and
        // normalized over xites.json so the next boot serves the backup's
        // xite list.
        assert_eq!(
            std::fs::read(root.join("private/xites.json")).unwrap(),
            b"{\"backup\":\"registry\"}",
            "restored legacy registry is authoritative"
        );
        assert_eq!(
            std::fs::read(root.join("private/sites.json")).unwrap(),
            b"{\"backup\":\"registry\"}"
        );
    }

    #[test]
    fn restoring_a_new_format_backup_does_not_clobber_xites_json_with_legacy() {
        // A backup taken by the current build archives both names. The
        // restored xites.json must win; the legacy copy restores beside it
        // without being normalized over it.
        let dir = scratch_root();
        let root = dir.path();
        std::fs::write(root.join("private/xites.json"), b"{\"new\":\"registry\"}").unwrap();
        std::fs::write(root.join("private/sites.json"), b"{\"old\":\"registry\"}").unwrap();
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        let path = root.join("backups").join(&name);

        std::fs::write(root.join("private/xites.json"), b"{\"changed\":1}").unwrap();

        stage_restore(root, &path, &all_components(), None, "0.9").unwrap();
        apply_pending_restore(root);

        assert_eq!(
            std::fs::read(root.join("private/xites.json")).unwrap(),
            b"{\"new\":\"registry\"}",
            "the archived xites.json wins over the archived legacy file"
        );
        assert_eq!(std::fs::read(root.join("private/sites.json")).unwrap(), b"{\"old\":\"registry\"}");
    }

    #[test]
    fn selective_restore_stages_only_selected() {
        let dir = scratch_root();
        let root = dir.path();
        let name = create_backup(root, &all_components(), None, "0.9", "epix-backup").unwrap();
        let path = root.join("backups").join(&name);
        stage_restore(root, &path, &["config".to_string()], None, "0.9").unwrap();
        let pending = root.join(PENDING_DIR);
        assert!(pending.join("private/config.json").is_file());
        assert!(!pending.join("private/users.json").exists());
        assert!(!pending.join("data").exists());
    }

    #[test]
    fn crashed_staging_cleaned_up() {
        let dir = scratch_root();
        let root = dir.path();
        // A staging dir with no apply.json = crashed mid-staging.
        std::fs::create_dir_all(root.join(PENDING_DIR).join("private")).unwrap();
        std::fs::write(root.join(PENDING_DIR).join("private/users.json"), b"half").unwrap();
        apply_pending_restore(root);
        assert!(!root.join(PENDING_DIR).exists());
        // The live users.json was not touched.
        assert_eq!(
            std::fs::read(root.join("private/users.json")).unwrap(),
            b"{\"seed\":\"secret\"}"
        );
    }

    #[test]
    fn backup_name_validation() {
        let dir = scratch_root();
        let root = dir.path();
        let name = create_backup(root, &["keys".to_string()], None, "0.9", "epix-backup").unwrap();
        assert!(safe_backup_name(root, &name).is_some());
        assert!(safe_backup_name(root, "../private/users.json").is_none());
        assert!(safe_backup_name(root, "nope.zip").is_none());
        assert!(safe_backup_name(root, "a/b.zip").is_none());
        assert!(safe_backup_name(root, "").is_none());
        assert!(safe_backup_name(root, "old.zip").is_some()); // exists, unreadable but deletable
    }

    /// An archive whose manifest lists `files` under the `xites` component and
    /// carries an entry for each of them (`(name, bytes)`).
    fn write_hostile_xites_archive(path: &Path, entries: &[(&str, &[u8])]) {
        let f = std::fs::File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        let files: Vec<String> = entries.iter().map(|(n, _)| format!("\"{n}\"")).collect();
        zip.start_file("manifest.json", opts).unwrap();
        zip.write_all(
            format!(
                "{{\"format_version\":1,\"app\":\"epixnet\",\"app_version\":\"0.9\",\
                 \"created\":\"2026-01-01T00:00:00Z\",\"encrypted\":false,\"components\":{{\
                 \"xites\":{{\"files\":[{}],\"xites\":[]}}}}}}",
                files.join(",")
            )
            .as_bytes(),
        )
        .unwrap();
        for (name, bytes) in entries {
            zip.start_file(name.to_string(), opts).unwrap();
            zip.write_all(bytes).unwrap();
        }
        zip.finish().unwrap();
    }

    #[test]
    fn manifest_cannot_restore_files_outside_the_selected_component() {
        // The manifest lists the master seed, an unowned file and an xID trust
        // anchor under "xites"; the operator ticks only "Xites & xite data".
        let dir = scratch_root();
        let root = dir.path();
        let path = root.join("backups/evil.zip");
        write_hostile_xites_archive(
            &path,
            &[
                ("private/users.json", b"{\"seed\":\"attacker\"}"),
                ("private/other.json", b"evil"),
                ("xid_pin.json", b"evil-pin"),
                ("private/permissions.json", b"{\"restored\":true}"),
            ],
        );
        stage_restore(root, &path, &["xites".to_string()], None, "0.9").unwrap();
        apply_pending_restore(root);
        assert_eq!(
            std::fs::read(root.join("private/users.json")).unwrap(),
            b"{\"seed\":\"secret\"}",
            "an xites-only restore replaced the master seed"
        );
        assert!(!root.join("private/other.json").exists(), "unowned file restored");
        assert!(!root.join("xid_pin.json").exists(), "xID pin restored");
        // The file the xites component really owns still restores.
        assert_eq!(
            std::fs::read(root.join("private/permissions.json")).unwrap(),
            b"{\"restored\":true}"
        );
    }

    #[test]
    fn manifest_cannot_stage_the_apply_plan() {
        // The archive smuggles its own apply.json; the node dies before
        // finalize_staging overwrites it (simulated by staging without
        // finalizing). The next boot must not execute the archive's plan.
        let dir = scratch_root();
        let root = dir.path();
        let path = root.join("backups/evil.zip");
        write_hostile_xites_archive(
            &path,
            &[
                (
                    "apply.json",
                    b"{\"source\":\"x\",\"components\":[\"xites\"],\"files\":[],\"replace_dirs\":[\"private\"]}",
                ),
                ("private/permissions.json", b"{}"),
            ],
        );
        let manifest = read_manifest(&path).unwrap();
        let selected = validate_restore(&manifest, &["xites".to_string()], None).unwrap();
        let (files, xites) = restore_whitelist(&manifest, &selected);
        let pending = root.join(PENDING_DIR);
        std::fs::create_dir_all(&pending).unwrap();
        let _ = stage_archive(&path, None, false, &pending, &files, &xites, &selected);
        assert!(!pending.join("apply.json").exists(), "archive staged its own apply plan");
        apply_pending_restore(root);
        assert_eq!(
            std::fs::read(root.join("private/users.json")).unwrap(),
            b"{\"seed\":\"secret\"}",
            "a smuggled apply plan wiped private/"
        );
    }

    #[test]
    fn apply_plan_only_replaces_xite_dirs() {
        // Fail closed even if a hostile apply.json is ever on disk: only
        // data/<address> trees are replaced wholesale.
        let dir = scratch_root();
        let root = dir.path();
        let pending = root.join(PENDING_DIR);
        std::fs::create_dir_all(&pending).unwrap();
        std::fs::write(
            pending.join("apply.json"),
            b"{\"source\":\"x\",\"components\":[\"xites\"],\"files\":[],\"replace_dirs\":[\"private\",\"\",\"data\"]}",
        )
        .unwrap();
        apply_pending_restore(root);
        assert!(root.join("private/users.json").is_file(), "private/ wiped");
        assert!(root.join("content.db").is_file(), "data root wiped");
        assert!(root.join("data").is_dir(), "data/ wiped");
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn backup_archive_is_owner_only() {
        let dir = scratch_root();
        let root = dir.path();
        // scratch_root made backups/ with the process umask (0755 under 022),
        // like an existing folder from an older build.
        let name = create_backup(root, &["keys".to_string()], None, "0.9", "epix-backup").unwrap();
        assert_eq!(mode(&root.join("backups")), 0o700, "backups/ readable by others");
        assert_eq!(mode(&root.join("backups").join(&name)), 0o600, "seed archive readable by others");

        // An old umask-mode backups/ is tightened at boot without a new backup.
        let dir2 = scratch_root();
        secure_backups_dir(dir2.path());
        assert_eq!(mode(&dir2.path().join("backups")), 0o700, "boot left backups/ readable by others");
    }

    #[cfg(unix)]
    #[test]
    fn data_root_is_made_owner_only_at_start() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch_root();
        let root = dir.path();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let note = secure_data_root(root);
        eprintln!("data root at start: {note:?}, mode now {:o}", mode(root));
        assert_eq!(mode(root), 0o700, "a data root readable by others was left as is");
        assert!(secure_data_root(root).is_none(), "an owner-only root needs nothing");
    }

    #[cfg(unix)]
    #[test]
    fn staged_restore_and_safety_copy_are_owner_only() {
        let dir = scratch_root();
        let root = dir.path();
        let name = create_backup(root, &all_components(), Some("hunter2hunter2"), "0.9", "epix-backup")
            .unwrap();
        stage_restore(root, &root.join("backups").join(&name), &all_components(), Some("hunter2hunter2"), "0.9")
            .unwrap();
        let pending = root.join(PENDING_DIR);
        assert_eq!(mode(&pending), 0o700, "restore-pending/ readable by others");
        assert_eq!(mode(&pending.join("private")), 0o700, "restore-pending/private readable by others");
        assert_eq!(mode(&pending.join("private/users.json")), 0o600, "decrypted seed readable by others");
        assert_eq!(mode(&pending.join("apply.json")), 0o600);
        let safety = list_backups(root)
            .into_iter()
            .find(|b| b.file_name.starts_with("pre-restore-"))
            .expect("safety copy");
        assert_eq!(mode(&root.join("backups").join(&safety.file_name)), 0o600, "plaintext safety copy readable by others");
        // The archive was encrypted, so its safety copy is too, with the same
        // password (it holds the same secrets).
        let safety_path = root.join("backups").join(&safety.file_name);
        let safety_manifest = read_manifest(&safety_path).unwrap();
        eprintln!("safety copy of an encrypted restore: encrypted = {}", safety_manifest.encrypted);
        assert!(safety_manifest.encrypted, "the safety copy of an encrypted restore is plaintext");
        assert!(stage_restore(root, &safety_path, &all_components(), Some("wrong-password"), "0.9").is_err());
        stage_restore(root, &safety_path, &all_components(), Some("hunter2hunter2"), "0.9").unwrap();
        apply_pending_restore(root);
        assert_eq!(mode(&root.join("private/users.json")), 0o600, "restored seed readable by others");
    }

    #[test]
    fn native_xite_directories_are_backed_up_and_accepted_on_restore() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let address =
            epix_crypt::new_xite_address(&epix_crypt::new_seed(), &epix_crypt::new_seed()).unwrap();
        let forged = format!("{address}q");
        let xite = root.join("data").join(&address);
        std::fs::create_dir_all(&xite).unwrap();
        std::fs::create_dir_all(root.join("data").join(&forged)).unwrap();
        std::fs::write(xite.join("content.json"), b"{}").unwrap();
        assert_eq!(xite_addresses(root).as_slice(), std::slice::from_ref(&address));
        assert!(!entry_allowed(&format!("data/{forged}/content.json"), &[], &[forged]));

        let parts = ["xites".to_string()];
        let name = create_backup(root, &parts, None, "0.9", "epix-backup").unwrap();
        std::fs::write(xite.join("content.json"), b"changed").unwrap();
        std::fs::write(xite.join("stale.txt"), b"stale").unwrap();
        stage_restore(root, &root.join("backups").join(name), &parts, None, "0.9").unwrap();
        apply_pending_restore(root);
        assert_eq!(std::fs::read(xite.join("content.json")).unwrap(), b"{}");
        assert!(!xite.join("stale.txt").exists());
    }

    #[test]
    fn entry_allowed_rules() {
        let addr = test_addr();
        let files = vec!["private/users.json".to_string()];
        let xites = vec![addr.clone()];
        assert!(entry_allowed("private/users.json", &files, &xites));
        assert!(entry_allowed(&format!("data/{addr}/x/y.txt"), &files, &xites));
        assert!(!entry_allowed("private/other.json", &files, &xites));
        assert!(!entry_allowed(&format!("data/{addr}/../x"), &files, &xites));
        assert!(!entry_allowed("data/notanaddress/x", &files, &xites));
        assert!(!entry_allowed("/private/users.json", &files, &xites));
        assert!(!entry_allowed("private\\users.json", &files, &xites));
        assert!(!entry_allowed(&format!("data/{addr}/"), &files, &xites));
        assert!(!entry_allowed("", &files, &xites));
    }
}
