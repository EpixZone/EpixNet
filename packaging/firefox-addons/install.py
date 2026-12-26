#!/usr/bin/env python3
"""Stage fixed resources without changing Mozilla's original update inventory."""
import argparse
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parent
MODULE_FILES = ("chrome.manifest", "manager.sys.mjs", "policy.sys.mjs", "theme.sys.mjs", "welcome.sys.mjs", "xite-address.sys.mjs", "browser-routing.sys.mjs", "manager.xhtml", "manager.css", "compatibility.json")

ROUTING_PERMISSIONS = ("proxy", "dns", "privacy", "browserSettings")


def restrict_extension_permissions(path: Path):
    # Firefox applies this policy to existing extensions too. It marks an
    # incompatible extension appDisabled and revokes blocked optional grants
    # without uninstalling it or deleting its data.
    if path.is_symlink():
        raise ValueError("Firefox policy file must not be a symbolic link")
    root = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    settings = root.setdefault("policies", {}).setdefault("ExtensionSettings", {})
    settings.setdefault("*", {})
    # In Firefox any per-ID entry replaces the entire wildcard policy.
    for entry in settings.values():
        blocked = entry.setdefault("blocked_permissions", [])
        blocked.extend(p for p in ROUTING_PERMISSIONS if p not in blocked)
        if "allowed_permissions" in entry:
            entry["allowed_permissions"] = [
                p for p in entry["allowed_permissions"] if p not in ROUTING_PERMISSIONS
            ]
    path.write_text(json.dumps(root, indent=2) + "\n", encoding="utf-8")


def install(resources: Path):
    if not resources.is_dir() or resources.is_symlink():
        raise ValueError("Firefox resources directory is missing or is a symbolic link")
    precomplete = resources / "precomplete"
    original = precomplete.read_bytes() if precomplete.exists() else None
    if original and any(name.encode() in original for name in ["epix-addons", "epix-addon-installer"]):
        raise ValueError("Firefox update inventory already contains custom installer resources")
    destination = resources / "distribution" / "epix-addon-installer"
    destination.mkdir(parents=True, exist_ok=True)
    restrict_extension_permissions(destination.parent / "policies.json")
    for name in MODULE_FILES:
        shutil.copyfile(ROOT / name, destination / name)
    shutil.copyfile(ROOT.parent.parent / "crates" / "epix-browser" / "assets" / "epix-address.js", destination / "epix-address.js")
    shutil.copyfile(ROOT.parent / "linux" / "icons" / "epix-128.png", destination / "welcome.png")
    theme = destination / "theme"
    theme.mkdir(exist_ok=True)
    shutil.copyfile(ROOT.parent.parent / "shells" / "epix-theme" / "manifest.json", theme / "manifest.json")
    pref = resources / "defaults" / "pref"
    pref.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "epix-addons.js", pref / "epix-addons.js")
    shutil.copyfile(ROOT / "epix-addons.cfg", resources / "epix-addons.cfg")
    if original is not None and precomplete.read_bytes() != original:
        raise RuntimeError("Mozilla's update inventory changed")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("resources", type=Path)
    install(parser.parse_args().resources)
