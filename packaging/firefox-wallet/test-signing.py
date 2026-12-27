#!/usr/bin/env python3
import json
from copy import deepcopy
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import prepare
import sign
import rebuild


class SigningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "epixnet"
        self.wallet = self.root / "wallet"
        for path in (self.repo, self.wallet):
            path.mkdir()
            subprocess.run(["git", "init", "-q", str(path)], check=True)
        (self.wallet / "source.js").write_text("// human-readable wallet source\n")
        (self.wallet / "package.json").write_text(json.dumps({"packageManager": "yarn@3.4.1"}))
        self.wallet_revision = self.commit(self.wallet)
        self.review = json.loads((HERE / "data-disclosure.json").read_text())
        self.review["wallet_revision"] = self.wallet_revision
        self.review_path = self.repo / "packaging/firefox-wallet/data-disclosure.json"
        self.review_path.parent.mkdir(parents=True)
        self.review["build_tools"].update(node="22.9.1", protoc="25.4", release_run=12345)
        (self.review_path.parent / "REVIEWER.txt").write_bytes((HERE / "REVIEWER.txt").read_bytes())
        self.review_path.write_text(json.dumps(self.review))
        (self.repo / "shells/wallet-ext").mkdir(parents=True)
        (self.repo / "shells/wallet-ext/README.md").write_bytes(b"Staged wallet\n")
        assets = self.repo / "crates/epix-browser/assets"
        assets.mkdir(parents=True)
        (assets / "wallet-toolbar-16.png").write_bytes(b"small Epix icon")
        (assets / "wallet-toolbar-48.png").write_bytes(b"large Epix icon")
        (assets / "epix-address.js").write_bytes(b"address();\n")
        (assets / "epix-urlbar.js").write_bytes(b"redirect();\n")
        (self.repo / "shells/wallet-ext.rev").write_text(self.wallet_revision[:12])
        self.archive = self.root / "wallet.zip"
        manifest = {"manifest_version": 2, "version": "1.0.0",
            "applications": {"gecko": {"id": prepare.WALLET_ID}}, "incognito": "spanning",
            "permissions": ["nativeMessaging", "proxy"], "optional_permissions": ["proxy", "tabs"],
            "browser_action": {"default_icon": {"16": "old16.png", "48": "old48.png"}, "default_popup": "popup.html"}}
        self.entries = {"manifest.json": json.dumps(manifest).encode(),
            "assets/toolbar-16.png": b"old small icon", "assets/toolbar-48.png": b"old large icon",
            "background.html": b"<script src=browser-polyfill.js></script><script src=background.js></script>",
            "background.js": b"// final wallet code",
            "toolbar.bundle.js": b"const sizes=[16,48];",
            "other.js": b"const a=[16,48],b=[16,48];",
            "epix-mobile-build.json": json.dumps({"revision": self.wallet_revision, "modifiedSource": False,
                "analyticsConfigured": False, "termsURL": "https://example.com/terms/", "privacyURL": "https://example.com/privacy/"}).encode()}
        prepare.write_archive(self.archive, self.entries)
        (self.repo / "shells/wallet-ext.sha256").write_text(prepare.sha256(self.archive.read_bytes()) + " wallet.zip\n")
        self.revision = self.commit(self.repo)
        self.browser = self.root / "browser"
        # Model a launcher export independently of the reviewer's packaging code.
        manifest.update(version="1.0.0.0", permissions=["nativeMessaging", "*://*/*"], optional_permissions=["tabs"])
        manifest["browser_action"]["default_icon"] = {"48": "assets/toolbar-48.png"}
        self.exported = {**self.entries,
            "manifest.json": json.dumps(manifest, sort_keys=True).encode(),
            "assets/toolbar-16.png": b"small Epix icon", "assets/toolbar-48.png": b"large Epix icon",
            "background.html": (b'<script src=browser-polyfill.js></script><script src="epix-urlbar.js"></script>'
                                b'<script src=background.js></script>'),
            "toolbar.bundle.js": b"const sizes=[48];",
            "epix-urlbar.js": b"(() => {\naddress();\nredirect();\n\n})();\n",
            "README.md": b"Staged wallet\n"}
        self.runtime = self.root / "runtime.xpi"
        self.write_launcher()
        self.args = SimpleNamespace(browser=self.browser, wallet_source=self.wallet, wallet_archive=self.archive,
            version="1.0.0.1", output=self.root / "prepared")

    def write_launcher(self):
        prepare.write_archive(self.runtime, self.exported)
        metadata = {"source_revision": self.revision[:12], "wallet_revision": self.wallet_revision[:12],
                    "wallet_source_sha256": prepare.source_fingerprint(self.entries),
                    "archive_sha256": prepare.sha256(self.runtime.read_bytes())}
        self.browser.write_text(f"#!{sys.executable}\nimport json,shutil,sys\nshutil.copyfile({str(self.runtime)!r},sys.argv[2])\nprint({json.dumps(metadata)!r})\n")
        self.browser.chmod(0o755)

    def commit(self, path):
        subprocess.run(["git", "-C", str(path), "add", "."], check=True)
        subprocess.run(["git", "-C", str(path), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "commit", "-qm", "Fixture source"], check=True)
        return subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()

    def test_prepare_keeps_payload_permissions_and_matching_source(self):
        receipt = prepare.prepare(self.args, self.repo)
        entries = sign.checked_preparation(self.args.output)
        self.assertEqual(entries["background.js"], self.entries["background.js"])
        manifest = json.loads(entries["manifest.json"])
        self.assertEqual(manifest["version"], self.args.version)
        self.assertEqual(manifest["incognito"], "spanning")
        self.assertEqual(manifest["permissions"], ["nativeMessaging", "*://*/*"])
        self.assertEqual(manifest["optional_permissions"], ["tabs"])
        self.assertEqual(manifest["browser_action"], {
            "default_icon": {"48": "assets/toolbar-48.png"}, "default_popup": "popup.html"})
        self.assertNotIn("applications", manifest)
        self.assertEqual(manifest["browser_specific_settings"], {"gecko": {
            "id": prepare.WALLET_ID, **self.review["gecko"]}})
        self.assertEqual(receipt["epixnet_revision"], self.revision)
        self.assertEqual(receipt["wallet_revision"], self.wallet_revision)
        source = prepare.read_archive(self.args.output / "source.zip")
        self.assertIn("epix-wallet/source.js", source)
        self.assertEqual(source["README.md"], source["BUILD.txt"])
        self.assertNotIn(b"build-essential", source["BUILD.txt"])
        self.assertNotIn(b"rustup", source["review-tools.sha256"])
        for tool in (b"rustup", b"cargo build", b"epix-browser --export-wallet"):
            self.assertNotIn(tool, source["build.sh"])
        self.assertIn(b"1.0.0.1", source["BUILD.txt"])
        self.assertIn(b"Node 22.9.1, the included Yarn 3.4.1 and protoc 25.4", source["BUILD.txt"])
        self.assertIn(b"/actions/runs/12345", source["BUILD.txt"])
        notes = source["REVIEWER.txt"].decode()
        self.assertIn(f"/epix-wallet/tree/{self.wallet_revision}", notes)
        self.assertIn(f"/EpixNet/tree/{self.revision}", notes)
        self.assertIn("https://example.com/privacy/", notes)
        self.assertIn("https://example.com/terms/", notes)
        with self.assertRaises(FileExistsError):
            prepare.prepare(self.args, self.repo)

    def unpack_source(self):
        prepare.prepare(self.args, self.repo)
        unpacked = self.root / "source"
        with zipfile.ZipFile(self.args.output / "source.zip") as archive:
            archive.extractall(unpacked)
        metadata = json.loads((unpacked / "SOURCE.json").read_text())
        rebuild.restore(unpacked, metadata)
        return unpacked, metadata

    def test_source_bundle_restores_exact_clean_git_metadata(self):
        unpacked, metadata = self.unpack_source()
        for name, revision in (("EpixNet", self.revision), ("epix-wallet", self.wallet_revision)):
            self.assertEqual(rebuild.git(unpacked / name, "rev-parse", "HEAD"), revision)
            self.assertEqual(rebuild.git(unpacked / name, "status", "--porcelain"), "")
        self.assertEqual(metadata["environment"]["EPIX_TERMS_URL"], "https://example.com/terms/")
        self.assertIn(b"EPIX_MOBILE_STORE_BUILD=1", (unpacked / "wallet-build-env.sh").read_bytes())
        rebuild.verify(self.entries, metadata["wallet_files"])
        with self.assertRaisesRegex(ValueError, "newly extracted"):
            rebuild.restore(unpacked, metadata)

    def extract_wallet(self, unpacked):
        raw = unpacked / "epix-wallet/apps/extension/build/firefox"
        with zipfile.ZipFile(self.archive) as archive:
            archive.extractall(raw)
        return raw

    def run_reviewer(self, unpacked, raw=None):
        # Expose only the tools needed to reach the stage under test.
        tools = self.root / "tools"
        tools.mkdir(exist_ok=True)
        if raw is None:
            (tools / "dirname").symlink_to(shutil.which("dirname"))
            command = [shutil.which("bash"), unpacked / "build.sh"]
        else:
            command = [sys.executable, unpacked / "rebuild.py", "package", raw,
                       "--output", unpacked / "rebuilt.xpi"]
        return subprocess.run(command, env={"PATH": str(tools)}, capture_output=True, text=True)

    def test_reviewer_build_matches_launcher_without_native_tools(self):
        unpacked, metadata = self.unpack_source()
        raw = self.extract_wallet(unpacked)
        rebuilt = unpacked / "rebuilt.xpi"
        result = self.run_reviewer(unpacked, raw)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(rebuilt.read_bytes(), (self.args.output / "unsigned.xpi").read_bytes())
        files = prepare.read_archive(rebuilt)
        for name, contents in self.exported.items():
            if name != "manifest.json":
                self.assertEqual(files[name], contents, name)
        rebuilt.unlink()
        metadata["unsigned_sha256"] = "0" * 64
        (unpacked / "SOURCE.json").write_text(json.dumps(metadata))
        failure = self.run_reviewer(unpacked, raw)
        self.assertNotEqual(failure.returncode, 0)
        self.assertIn("archive differs", failure.stderr)
        self.assertFalse(rebuilt.exists())

    def test_reviewer_verifies_files_before_and_after_branding(self):
        unpacked, _ = self.unpack_source()
        raw = self.extract_wallet(unpacked)
        # The original and replacement icon must each match their respective digests.
        original = raw / "assets/toolbar-16.png"
        branded = unpacked / "EpixNet/crates/epix-browser/assets/wallet-toolbar-16.png"
        for path in (original, branded):
            with self.subTest(path=path):
                contents = path.read_bytes()
                path.write_bytes(b"changed")
                failure = self.run_reviewer(unpacked, raw)
                path.write_bytes(contents)
                self.assertNotEqual(failure.returncode, 0)
                self.assertIn("assets/toolbar-16.png", failure.stderr)
                self.assertFalse((unpacked / "rebuilt.xpi").exists())

    def test_prepare_rejects_launcher_drift_even_with_matching_receipt(self):
        self.exported["epix-urlbar.js"] = b"changed"
        self.runtime.unlink()
        self.write_launcher()
        with self.assertRaisesRegex(ValueError, r"differs from launcher export: epix-urlbar\.js"):
            prepare.prepare(self.args, self.repo)
        self.assertFalse((self.args.output / "provenance.json").exists())

    def test_missing_review_tool_fails_before_the_first_download(self):
        unpacked, _ = self.unpack_source()
        result = self.run_reviewer(unpacked)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Missing curl", result.stderr)
        self.assertIn("README.md", result.stderr)
        self.assertFalse((unpacked / ".review-build").exists())

    def test_background_injection_requires_one_unambiguous_polyfill(self):
        script = b'<script src="epix-urlbar.js"></script>'
        for quote in (b'"', b"'", b""):
            html = b"<script src=" + quote + b"browser-polyfill.js" + quote + b"></script>"
            self.assertEqual(rebuild.background_page(html), html + script)
            self.assertEqual(rebuild.background_page(html * 2), html * 2)
            self.assertEqual(rebuild.background_page(html + script), html + script)

    def test_submission_preserves_all_browser_settings_and_rejects_conflicting_aliases(self):
        settings = {"gecko": {"id": prepare.WALLET_ID, "strict_min_version": "102.0",
                              "strict_max_version": "160.*"}, "safari": {"strict_min_version": "16"}}
        expected = {"browser_specific_settings": {"gecko": {**settings["gecko"], **self.review["gecko"]},
                                                  "safari": settings["safari"]}, "version": "2"}
        for manifest in ({"applications": settings}, {"browser_specific_settings": settings},
                         {"applications": settings, "browser_specific_settings": settings}):
            self.assertEqual(json.loads(rebuild.submission_manifest(manifest, "2", self.review["gecko"])), expected)
        with self.assertRaisesRegex(ValueError, "conflicting browser settings"):
            rebuild.submission_manifest({"applications": settings, "browser_specific_settings": {}}, "2", self.review["gecko"])

    def test_source_recipe_rejects_unmatched_package_manager(self):
        self.review["build_tools"]["yarn"] = "3.9.0"
        self.review_path.write_text(json.dumps(self.review))
        updated = self.commit(self.repo)
        self.browser.write_text(self.browser.read_text().replace(self.revision[:12], updated[:12]))
        with self.assertRaisesRegex(ValueError, "Yarn version differs"):
            prepare.prepare(self.args, self.repo)

    def test_unreviewed_wallet_pin_stops_preparation(self):
        self.review["wallet_revision"] = "0" * 40
        self.review_path.write_text(json.dumps(self.review))
        self.commit(self.repo)
        with self.assertRaisesRegex(ValueError, "Review the data disclosure"):
            prepare.prepare(self.args, self.repo)
        self.assertFalse(self.args.output.exists())

    def test_lint_warnings_block_submission_and_are_retained(self):
        prepare.prepare(self.args, self.repo)
        report = {"summary": {"errors": 0, "warnings": 1}, "warnings": [{"code": "DANGEROUS_EVAL"}]}
        completed = SimpleNamespace(stdout=json.dumps(report), returncode=1)
        with patch.object(sign, "pinned_cli", return_value="web-ext"), \
                patch.object(sign.subprocess, "run", return_value=completed) as command, \
                patch.dict(os.environ, {"WEB_EXT_API_KEY": "fixture", "WEB_EXT_API_SECRET": "fixture"}):
            with self.assertRaisesRegex(ValueError, "Submission was not attempted"):
                sign.sign(self.args.output, self.root / "returned")
        command.assert_called_once()
        self.assertEqual(json.loads((self.args.output / "lint.json").read_text()), report)
        self.assertFalse((self.root / "returned").exists())

    def reviewed_fixture(self):
        receipt = prepare.prepare(self.args, self.repo)
        review = json.loads(sign.REVIEW_FILE.read_text())
        for finding in review["findings"]:
            finding["diagnostic"]["file"] = "background.js"
            finding["bundle_sha256"] = prepare.sha256(self.entries["background.js"])
        for key in ("wallet_revision", "version", "unsigned_sha256"):
            review[key] = receipt[key]
        path = self.root / "fixture-review.json"
        path.write_text(json.dumps(review))
        fixture = patch.object(sign, "REVIEW_FILE", path)
        fixture.start()
        self.addCleanup(fixture.stop)
        diagnostics = [row["diagnostic"] for row in reversed(review["findings"])]
        return {"metadata": {"id": review["extension_id"], "version": receipt["version"]},
                "summary": {"warnings": len(diagnostics), "errors": 0, "notices": 0},
                "count": len(diagnostics), "warnings": diagnostics, "errors": [], "notices": []}

    def test_reviewed_submission_sends_original_report_source_instructions_and_notes(self):
        report = self.reviewed_fixture()
        raw = json.dumps(report, indent=1) + "\n"
        output = self.root / "returned"
        expected = sign.checked_preparation(self.args.output)

        def service(command, check, **kwargs):
            if "lint" in command:
                self.assertIn("--warnings-as-errors", command)
                return SimpleNamespace(stdout=raw, returncode=1)
            self.assertTrue(check)
            self.assertIn("--channel=unlisted", command)
            source = prepare.read_archive(Path(command[command.index("--upload-source-code") + 1]))
            self.assertEqual(source["mozilla-lint.json"], raw.encode())
            self.assertEqual(source["reviewed-findings.json"], sign.REVIEW_FILE.read_bytes())
            self.assertIn("epix-wallet/source.js", source)
            self.assertIn("EpixNet/shells/wallet-ext.rev", source)
            self.assertIn(b"bash build.sh", source["BUILD.txt"])
            self.assertIn(b'rebuild.py" package', source["build.sh"])
            self.assertIn(b"protoc-23.4-linux-aarch_64.zip", source["review-tools.sha256"])
            metadata = json.loads(Path(command[command.index("--amo-metadata") + 1]).read_text())
            self.assertIn("mozilla-lint.json", metadata["version"]["approval_notes"])
            self.assertLessEqual(len(metadata["version"]["approval_notes"]), sign.AMO_NOTES_LIMIT)
            prepare.write_archive(output / "wallet.xpi", expected)

        with patch.object(sign, "pinned_cli", return_value="web-ext"), \
                patch.object(sign.subprocess, "run", side_effect=service) as command, \
                patch.dict(os.environ, {"WEB_EXT_API_KEY": "fixture", "WEB_EXT_API_SECRET": "fixture"}):
            with self.assertRaisesRegex(ValueError, "not attempted"):
                sign.sign(self.args.output, output)
            self.assertFalse(output.exists())
            receipt = sign.sign(self.args.output, output, reviewed_warnings=True)
        self.assertEqual(command.call_count, 3)
        self.assertFalse(receipt["firefox_signature_verified"])

    def test_oversized_reviewer_notes_stop_before_upload(self):
        receipt = prepare.prepare(self.args, self.repo)
        prepared = self.args.output
        source = prepared / "source.zip"
        entries = prepare.read_archive(source)
        entries["REVIEWER.txt"] = b"A" * sign.AMO_NOTES_LIMIT
        source.unlink()
        prepare.write_archive(source, entries)
        receipt["source_sha256"] = prepare.sha256(source.read_bytes())
        (prepared / "provenance.json").write_text(json.dumps(receipt))
        completed = SimpleNamespace(stdout=json.dumps({"summary": {"errors": 0, "warnings": 0}}), returncode=0)
        with patch.object(sign, "pinned_cli", return_value="web-ext"), \
                patch.object(sign.subprocess, "run", return_value=completed) as command, \
                patch.dict(os.environ, {"WEB_EXT_API_KEY": "fixture", "WEB_EXT_API_SECRET": "fixture"}):
            with self.assertRaisesRegex(ValueError, "3,000-character"):
                sign.sign(prepared, self.root / "oversize")
        command.assert_called_once()

    def test_prepare_only_writes_the_reviewed_source_without_publisher_credentials(self):
        report = self.reviewed_fixture()
        completed = SimpleNamespace(stdout=json.dumps(report), returncode=1)
        with patch.dict(os.environ, {}, clear=True), patch.object(sign, "pinned_cli", return_value="web-ext"), \
                patch.object(sign.subprocess, "run", return_value=completed) as command:
            _, source, metadata = sign.prepare_upload(self.args.output, self.root / "review", reviewed_warnings=True)
        command.assert_called_once()
        self.assertIn("lint", command.call_args.args[0])
        entries = prepare.read_archive(source)
        self.assertEqual(json.loads(entries["mozilla-lint.json"]), report)
        self.assertEqual(entries["reviewed-findings.json"], sign.REVIEW_FILE.read_bytes())
        self.assertIn("BUILD.txt", entries)
        self.assertIn("reviewed-findings.json", json.loads(metadata.read_text())["version"]["approval_notes"])

    def test_review_rejects_changes_to_diagnostics_candidate_or_lint_status(self):
        report = self.reviewed_fixture()
        candidate = sign.checked_preparation(self.args.output)
        for field in ("code", "message", "file", "line", "column", "description", "_type"):
            with self.subTest(field=field):
                changed = deepcopy(report)
                changed["warnings"][0][field] = "different"
                with self.assertRaisesRegex(ValueError, "diagnostics differ"):
                    sign.verify_review(self.args.output, candidate, changed, 1)
        for warnings in (report["warnings"][:-1], report["warnings"] + report["warnings"][:1],
                         [report["warnings"][1], *report["warnings"][1:]]):
            with self.assertRaisesRegex(ValueError, "diagnostics differ"):
                sign.verify_review(self.args.output, candidate, {**report, "warnings": warnings}, 1)
        for change in ({"errors": [{}]}, {"notices": [{}]}, {"count": 0},
                       {"summary": {"errors": 0, "warnings": 0, "notices": 0}},
                       {"metadata": {**report["metadata"], "id": "other"}},
                       {"metadata": {**report["metadata"], "version": "old"}}):
            with self.assertRaisesRegex(ValueError, "lint status differs"):
                sign.verify_review(self.args.output, candidate, {**report, **change}, 1)
        for code in (0, 2, -1):
            with self.assertRaisesRegex(ValueError, "lint status differs"):
                sign.verify_review(self.args.output, candidate, report, code)
        for key in ("extension_id", "wallet_revision", "version", "unsigned_sha256", "tools"):
            review = json.loads(sign.REVIEW_FILE.read_text())
            sign.REVIEW_FILE.write_text(json.dumps({**review, key: "different"}))
            with self.assertRaisesRegex(ValueError, "candidate or validation tools differ"):
                sign.verify_review(self.args.output, candidate, report, 1)
            sign.REVIEW_FILE.write_text(json.dumps(review))
        changed_bundle = {**candidate, report["warnings"][0]["file"]: b"changed"}
        with self.assertRaisesRegex(ValueError, "Reviewed bundle changed"):
            sign.verify_review(self.args.output, changed_bundle, report, 1)

    def test_submission_version_must_upgrade_the_installed_wallet(self):
        self.args.version = "1.0.0"
        with self.assertRaisesRegex(ValueError, "newer than the installed"):
            prepare.prepare(self.args, self.repo)

    def test_dirty_source_and_changed_pinned_archive_stop_preparation(self):
        (self.wallet / "source.js").write_text("changed")
        with self.assertRaisesRegex(ValueError, "uncommitted"):
            prepare.prepare(self.args, self.repo)
        (self.wallet / "source.js").write_text("// human-readable wallet source\n")
        self.archive.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            prepare.prepare(self.args, self.repo)
        self.assertFalse(self.args.output.exists())

    def test_stale_launcher_or_local_wallet_override_is_rejected(self):
        original = self.browser.read_text()
        for old, new in [(self.revision[:12], "0" * 12),
                         (prepare.source_fingerprint(self.entries), "0" * 64),
                         (prepare.sha256(self.runtime.read_bytes()), "0" * 64)]:
            self.args.output = self.root / f"rejected-{len(list(self.root.iterdir()))}"
            self.browser.write_text(original.replace(old, new))
            with self.assertRaises(ValueError):
                prepare.prepare(self.args, self.repo)

    def test_signing_refuses_tampering_and_requires_publisher_credentials(self):
        prepare.prepare(self.args, self.repo)
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "WEB_EXT_API_KEY"):
                sign.sign(self.args.output, self.root / "signed")
        self.assertFalse((self.root / "signed").exists())
        (self.args.output / "extension/background.js").write_text("changed")
        with self.assertRaisesRegex(ValueError, "changed"):
            sign.checked_preparation(self.args.output)
        (self.args.output / "unsigned.xpi").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed"):
            sign.checked_preparation(self.args.output)

    def test_submission_returns_an_unverified_receipt_without_exposing_credentials(self):
        prepare.prepare(self.args, self.repo)
        tools = self.root / "tools"
        for name, version in sign.TOOL_VERSIONS.items():
            package = tools / "node_modules" / name / "package.json"
            package.parent.mkdir(parents=True)
            package.write_text(json.dumps({"version": version}))
        output = self.root / "returned"
        expected = sign.checked_preparation(self.args.output)

        def service(command, check, **kwargs):
            if "lint" in command:
                self.assertIn("--warnings-as-errors", command)
                return SimpleNamespace(stdout=json.dumps({"summary": {"errors": 0, "warnings": 0}}), returncode=0)
            self.assertTrue(check)
            self.assertIn("--channel=unlisted", command)
            self.assertNotIn("fixture-issuer", command)
            self.assertNotIn("fixture-secret", command)
            source = prepare.read_archive(Path(command[command.index("--upload-source-code") + 1]))
            notes = json.loads(Path(command[command.index("--amo-metadata") + 1]).read_text())["version"]["approval_notes"]
            self.assertIn(source["REVIEWER.txt"].decode(), notes)
            self.assertIn("Chainapsis", notes)
            self.assertIn("DATA-DISCLOSURE.md", notes)
            self.assertIn("review-site.html", notes)
            self.assertEqual(json.loads(source["mozilla-lint.json"])["summary"]["warnings"], 0)
            self.assertNotIn("reviewed-findings.json", source)
            self.assertNotIn("reviewed-findings.json", notes)
            prepare.write_archive(output / "wallet.xpi", expected)

        with patch.object(sign, "ROOT", tools), patch.object(sign.subprocess, "run", service), \
                patch.dict(os.environ, {"WEB_EXT_API_KEY": "fixture-issuer", "WEB_EXT_API_SECRET": "fixture-secret"}):
            receipt = sign.sign(self.args.output, output)
        self.assertFalse(receipt["firefox_signature_verified"])
        self.assertEqual(receipt["sha256"], prepare.sha256((output / "wallet.xpi").read_bytes()))

    def test_rejects_a_different_linter_resolved_by_web_ext(self):
        for name, version in sign.TOOL_VERSIONS.items():
            directory = self.root / "node_modules" / name
            directory.mkdir(parents=True)
            (directory / "package.json").write_text(json.dumps({"version": version}))
        nested = self.root / "node_modules/web-ext/node_modules/addons-linter"
        nested.mkdir(parents=True)
        (nested / "package.json").write_text('{"version":"1.0.0"}')
        with patch.object(sign, "ROOT", self.root), self.assertRaisesRegex(ValueError, "pinned signing tools"):
            sign.pinned_cli()

    def test_returned_payload_must_match_but_signature_filenames_are_not_trusted(self):
        candidate = self.root / "returned.xpi"
        prepare.write_archive(candidate, {**self.entries, "META-INF/cose.sig": b"not a real signature"})
        sign.verify_returned_content(candidate, self.entries)
        candidate.unlink()
        prepare.write_archive(candidate, {**self.entries, "background.js": b"changed"})
        with self.assertRaisesRegex(ValueError, "different"):
            sign.verify_returned_content(candidate, self.entries)

    def test_versions_and_unsafe_archive_paths_are_rejected(self):
        for version in ["", "1.2.3.4.5", "01.1", "1.65536", "1/2", "1-beta"]:
            with self.assertRaises(ValueError):
                prepare.release_version(version)
        for name in ["../outside", "/absolute", "C:/outside", "a\\outside", "./manifest.json"]:
            archive = self.root / "bad.zip"
            with zipfile.ZipFile(archive, "w") as output:
                output.writestr(name, b"bad")
            with self.assertRaises(ValueError):
                prepare.read_archive(archive)


if __name__ == "__main__":
    unittest.main()
