#!/usr/bin/env python3
"""Brand the staged browser bundle before signing it on macOS."""

import argparse
from pathlib import Path
import plistlib
import shutil
import subprocess


def brand_browser(app, icon):
    resources = app / "Contents/Resources"
    info = app / "Contents/Info.plist"
    original = info.read_bytes()
    metadata = plistlib.loads(original)

    # The foreground browser needs a distinct identity from an installed Firefox.
    metadata["CFBundleIdentifier"] = "zone.epix.firefox"
    metadata["CFBundleName"] = metadata["CFBundleDisplayName"] = "EpixNet"
    # A named AppIcon in Assets.car takes precedence over the .icns on newer ESRs.
    # Leave the catalog in place for the browser's other resources.
    metadata.pop("CFBundleIconName", None)
    metadata["CFBundleIconFile"] = "firefox.icns"
    shutil.copyfile(icon, resources / "firefox.icns")
    fmt = plistlib.FMT_BINARY if original.startswith(b"bplist") else plistlib.FMT_XML
    info.write_bytes(plistlib.dumps(metadata, fmt=fmt, sort_keys=False))

    for strings in resources.glob("*.lproj/InfoPlist.strings"):
        # Firefox ships UTF-16 OpenStep .strings. plutil also reads XML and binary
        # input. A compiled binary string table is valid in all three cases.
        xml = subprocess.check_output(["/usr/bin/plutil", "-convert", "xml1", "-o", "-", strings])
        localized = plistlib.loads(xml)
        names = [key for key in ("CFBundleName", "CFBundleDisplayName")
                 if key in localized and localized[key] != "EpixNet"]
        if names:
            for key in names:
                localized[key] = "EpixNet"
            strings.write_bytes(plistlib.dumps(localized, fmt=plistlib.FMT_BINARY, sort_keys=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="staged Firefox.app")
    parser.add_argument("icon", type=Path, help="outer EpixNet .icns")
    args = parser.parse_args()
    brand_browser(args.app, args.icon)
