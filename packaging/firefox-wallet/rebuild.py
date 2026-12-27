#!/usr/bin/env python3
"""Restore submitted Git provenance and compare an independent wallet rebuild."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
import zipfile


def git(repository, *arguments, data=None):
    return subprocess.check_output(["git", "-C", str(repository), *arguments], input=data).strip().decode()


def source_path(repository, name):
    relative = PurePosixPath(name)
    path = repository / name
    if (relative.is_absolute() or ".." in relative.parts or "\\" in name
            or path.is_symlink() or not path.resolve().is_relative_to(repository.resolve())):
        raise ValueError("Source path escapes its repository")
    return path


def restore(root, metadata):
    for name, snapshot in metadata["repositories"].items():
        repository = source_path(root, name)
        if (repository / ".git").exists():
            raise ValueError("Restore requires newly extracted sources without existing Git metadata")
        git(repository, "init", "--quiet")
        index = bytearray()
        for entry in snapshot["files"]:
            path = source_path(repository, entry["path"])
            identity = git(repository, "hash-object", "-w", "--stdin", data=path.read_bytes())
            if identity != entry["blob"] or entry["mode"] not in ("100644", "100755"):
                raise ValueError("Extracted source differs from its original Git blob")
            path.chmod(0o755 if entry["mode"] == "100755" else 0o644)
            index.extend(f'{entry["mode"]} {identity}\t{entry["path"]}\0'.encode())
        git(repository, "update-index", "-z", "--index-info", data=bytes(index))
        tree = git(repository, "write-tree")
        commit = snapshot["commit"]
        if not commit.startswith(f"tree {tree}\n"):
            raise ValueError("Reconstructed source tree differs from its committed tree")
        identity = git(repository, "hash-object", "-w", "-t", "commit", "--stdin", data=commit.encode())
        if identity != snapshot["revision"]:
            raise ValueError("Commit metadata differs from the recorded revision")
        (repository / ".git/HEAD").write_text(identity + "\n")
        (repository / ".git/shallow").write_text(identity + "\n")
        if git(repository, "status", "--porcelain", "--untracked-files=normal"):
            raise ValueError("Restored source is not clean")
        print(f"Restored {name} at {identity}")


def write_archive(path, entries):
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in sorted(entries.items()):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, content)


def write_verified_archive(path, entries, expected_digest):
    with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
        candidate = Path(scratch) / "rebuilt.xpi"
        write_archive(candidate, entries)
        digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
        if digest != expected_digest:
            raise ValueError("Rebuilt XPI archive differs from the submitted SHA-256")
        path.hardlink_to(candidate)
    print(f"Verified {digest}  {path}")


def reviewed_gecko_settings(repository, wallet_revision):
    path = repository / "packaging/firefox-wallet/data-disclosure.json"
    review = json.loads(path.read_text())
    if review["wallet_revision"] != wallet_revision:
        raise ValueError("Review the data disclosure for the pinned wallet revision")
    return review["gecko"]


def submission_manifest(manifest, version, reviewed_settings):
    if "applications" in manifest:
        legacy = manifest.pop("applications")
        if "browser_specific_settings" in manifest and manifest["browser_specific_settings"] != legacy:
            raise ValueError("Firefox manifest contains conflicting browser settings")
        manifest["browser_specific_settings"] = legacy
    gecko = manifest["browser_specific_settings"]["gecko"]
    for key in ("strict_min_version", "data_collection_permissions"):
        gecko[key] = reviewed_settings[key]
    manifest["version"] = version
    return (json.dumps(manifest, indent=2) + "\n").encode()


def wallet_manifest(contents, version, settings):
    # The launcher's serde_json maps are sorted, including nested objects.
    manifest = json.loads(contents, object_pairs_hook=lambda pairs: dict(sorted(pairs)))
    for key in ("action", "browser_action"):
        action = manifest.get(key, {})
        icons = action.get("default_icon")
        if isinstance(icons, dict) and "48" in icons:
            action["default_icon"] = {"48": "assets/toolbar-48.png"}
    # EpixNet manages the browser route itself.
    for name in ("permissions", "optional_permissions"):
        if name in manifest:
            manifest[name] = [p for p in manifest[name] if p != "proxy"]
    permissions = manifest.get("permissions")
    if manifest.get("manifest_version") == 2 and permissions is not None and "*://*/*" not in permissions:
        permissions.append("*://*/*")
    return submission_manifest(manifest, version, settings)


def background_page(html):
    anchors = [b"<script src=" + quote + b"browser-polyfill.js" + quote + b"></script>"
               for quote in (b'"', b"'", b"")]
    if b"epix-urlbar.js" in html or sum(html.count(anchor) for anchor in anchors) != 1:
        return html
    anchor = next(anchor for anchor in anchors if anchor in html)
    return html.replace(anchor, anchor + b'<script src="epix-urlbar.js"></script>', 1)


def package_wallet(entries, repository, version, settings):
    """Apply the launcher changes used by the pinned wallet. prepare.py checks parity with ext.rs."""
    assets = repository / "crates/epix-browser/assets"
    files = entries.copy()
    files["manifest.json"] = wallet_manifest(entries["manifest.json"], version, settings)
    files["README.md"] = (repository / "shells/wallet-ext/README.md").read_bytes()
    for size in (16, 48):
        files[f"assets/toolbar-{size}.png"] = (assets / f"wallet-toolbar-{size}.png").read_bytes()
    for name, content in entries.items():
        if name.endswith(".js") and content.count(b"[16,48]") == 1:
            files[name] = content.replace(b"[16,48]", b"[48]", 1)
    files["background.html"] = background_page(entries["background.html"])
    files["epix-urlbar.js"] = (b"(() => {\n" + (assets / "epix-address.js").read_bytes()
                               + (assets / "epix-urlbar.js").read_bytes() + b"\n})();\n")
    return files


def verify(entries, expected):
    actual = {name: hashlib.sha256(content).hexdigest() for name, content in entries.items()}
    different = sorted(name for name in actual.keys() | expected.keys() if actual.get(name) != expected.get(name))
    if different:
        raise ValueError("Rebuilt payload differs: " + ", ".join(different))
    print(f"Verified all {len(expected)} rebuilt files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    operations = parser.add_subparsers(dest="operation", required=True)
    operations.add_parser("restore")
    package = operations.add_parser("package")
    package.add_argument("directory", type=Path, help="Rebuilt Firefox wallet directory")
    package.add_argument("--output", type=Path, required=True, help="New path for the verified unsigned XPI")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    metadata = json.loads((root / "SOURCE.json").read_text())
    if args.operation == "restore":
        restore(root, metadata)
        return
    directory = args.directory
    paths = list(directory.rglob("*"))
    if directory.is_symlink() or any(path.is_symlink() for path in paths):
        raise ValueError("Rebuilt wallet contains symbolic links")
    entries = {path.relative_to(directory).as_posix(): path.read_bytes() for path in paths if path.is_file()}
    verify(entries, metadata["wallet_files"])
    wallet_revision = metadata["repositories"]["epix-wallet"]["revision"]
    settings = reviewed_gecko_settings(root / "EpixNet", wallet_revision)
    packaged = package_wallet(entries, root / "EpixNet", metadata["version"], settings)
    verify(packaged, metadata["final_files"])
    write_verified_archive(args.output, packaged, metadata["unsigned_sha256"])


if __name__ == "__main__":
    main()
