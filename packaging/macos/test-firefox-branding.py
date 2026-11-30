#!/usr/bin/env python3
"""Run on macOS. Set EPIX_TEST_FIREFOX_APP to also test an actual packaged ESR."""

import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent


class BrowserBrandingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="epix-branding-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.app = self.root / "Firefox.app"
        self.resources = self.app / "Contents/Resources"
        self.info = self.app / "Contents/Info.plist"

    def brand(self):
        subprocess.run([sys.executable, HERE / "brand-firefox.py", self.app,
                        HERE / "AppIcon.icns"], check=True)

    def fixture(self, **keys):
        self.resources.mkdir(parents=True)
        self.info.write_bytes(plistlib.dumps({"CFBundleExecutable": "firefox", **keys}))

    def test_catalog_browser_and_localized_names(self):
        self.fixture(CFBundleIconName="AppIcon", CFBundleName="Firefox")
        catalog = self.resources / "Assets.car"
        catalog.write_bytes(b"opaque compiled assets")
        en = self.resources / "en.lproj/InfoPlist.strings"
        en.parent.mkdir()
        en.write_text('CFBundleName = "Firefox";\n"CFBundleDisplayName" = "Firefox ESR";\n'
                      'NSCameraUsageDescription = "Use the camera";\n', encoding="utf-16")
        fr = self.resources / "fr.lproj/InfoPlist.strings"
        fr.parent.mkdir()
        untouched = plistlib.dumps({"NSCameraUsageDescription": "Utiliser la caméra"})
        fr.write_bytes(untouched)

        self.brand()

        metadata = plistlib.loads(self.info.read_bytes())
        self.assertNotIn("CFBundleIconName", metadata)
        self.assertEqual(metadata["CFBundleIconFile"], "firefox.icns")
        self.assertEqual(metadata["CFBundleIdentifier"], "zone.epix.firefox")
        self.assertEqual(metadata["CFBundleExecutable"], "firefox")
        self.assertEqual(metadata["CFBundleName"], "EpixNet")
        self.assertEqual(metadata["CFBundleDisplayName"], "EpixNet")
        self.assertEqual(plistlib.loads(en.read_bytes()), {
            "CFBundleName": "EpixNet", "CFBundleDisplayName": "EpixNet",
            "NSCameraUsageDescription": "Use the camera",
        })
        self.assertEqual(fr.read_bytes(), untouched)
        self.assertEqual(catalog.read_bytes(), b"opaque compiled assets")
        self.assertEqual((self.resources / "firefox.icns").read_bytes(),
                         (HERE / "AppIcon.icns").read_bytes())

    def test_older_browser_with_only_an_icns(self):
        self.fixture(CFBundleIconFile="firefox.icns")
        self.brand()
        self.assertEqual(plistlib.loads(self.info.read_bytes())["CFBundleIconFile"], "firefox.icns")
        self.assertFalse((self.resources / "Assets.car").exists())

    @unittest.skipUnless(os.getenv("EPIX_TEST_FIREFOX_APP"), "supply a Firefox.app for the AppKit smoke test")
    def test_rendered_icon_of_real_browser(self):
        # Only the disposable copy is branded. Compare two application bundle icons
        # through Launch Services so both go through the same macOS rendering path.
        subprocess.run(["/bin/cp", "-R", os.environ["EPIX_TEST_FIREFOX_APP"], self.app], check=True)
        self.brand()
        reference = self.root / "Reference.app"
        resources = reference / "Contents/Resources"
        resources.mkdir(parents=True)
        (reference / "Contents/MacOS").mkdir()
        shutil.copy("/usr/bin/true", reference / "Contents/MacOS/reference")
        shutil.copy(HERE / "AppIcon.icns", resources / "AppIcon.icns")
        (reference / "Contents/Info.plist").write_bytes(plistlib.dumps({
            "CFBundleName": "Reference", "CFBundlePackageType": "APPL",
            "CFBundleIdentifier": "zone.epix.test.branding", "CFBundleExecutable": "reference",
            "CFBundleIconFile": "AppIcon.icns",
        }))
        subprocess.run(["/usr/bin/swift", HERE / "test-firefox-icon.swift", reference, self.app],
                       check=True)


if __name__ == "__main__":
    unittest.main()
