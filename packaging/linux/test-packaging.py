#!/usr/bin/env python3
"""Offline regressions for Linux bundle architecture and desktop registration."""
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("package_linux", HERE / "package-linux.py")
packaging = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(packaging)


def elf(path, machine=62, bits=2):
    header = bytearray(64)
    header[:6] = b"\x7fELF" + bytes([bits, 1])
    struct.pack_into("<H", header, 18, machine)
    path.write_bytes(header)
    path.chmod(0o755)


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_rejects_32_bit_firefox_and_mixed_libxul(self):
        elf(self.root / "firefox", machine=3, bits=1)
        elf(self.root / "libxul.so")
        with self.assertRaisesRegex(ValueError, "expected 64-bit"):
            packaging.check_firefox(self.root, "x86_64")
        elf(self.root / "firefox")
        elf(self.root / "libxul.so", machine=183)
        with self.assertRaisesRegex(ValueError, "does not match"):
            packaging.check_firefox(self.root, "x86_64")

    def test_missing_browser_core_and_execute_permission_fail_closed(self):
        elf(self.root / "firefox")
        with self.assertRaisesRegex(ValueError, "Missing"):
            packaging.check_firefox(self.root, "x86_64")
        elf(self.root / "libxul.so")
        (self.root / "firefox").chmod(0o644)
        with self.assertRaisesRegex(ValueError, "not executable"):
            packaging.check_firefox(self.root, "x86_64")

    def test_tampered_cached_tool_is_not_executed(self):
        digest = json.loads((HERE / "tools.json").read_text())["nfpm"]["sha256"]
        (self.root / f"nfpm-{digest}.download").write_bytes(b"not the pinned executable")
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            packaging.tool("nfpm", self.root)
        self.assertFalse((self.root / "nfpm").exists())

    def sandbox_profile(self, path):
        return subprocess.check_output([
            "bash", str(HERE / "enable-sandbox.sh"), "--print-profile", "--firefox-path", path,
        ], text=True)

    def private_folder(self):
        # A folder only this user can write, with no world-writable folder
        # above it (the role /run/user/<uid> plays for the AppImage launcher).
        base = HERE.parents[1] / "target"
        base.mkdir(exist_ok=True)  # absent in a checkout that never built
        folder = Path(tempfile.mkdtemp(dir=base))
        folder.chmod(0o700)
        self.addCleanup(shutil.rmtree, folder, True)
        return folder

    def test_sandbox_permission_survives_appimage_remounts(self):
        private = self.private_folder()
        self.assertEqual(
            self.sandbox_profile(f"{private}/.mount_MyNameAb0123/usr/bin/firefox/firefox"),
            self.sandbox_profile(f"{private}/.mount_MyNameCd4567/usr/bin/firefox/firefox"),
        )
        self.assertEqual(
            self.sandbox_profile(f"{private}/.mount_EpixNeAb0123/usr/bin/firefox/firefox"),
            self.sandbox_profile(f"{private}/.mount_EpixNeCd4567/usr/bin/firefox/firefox"),
        )
        # The AppImage rule is its own profile, never the native /opt rule.
        self.assertNotEqual(
            self.sandbox_profile(f"{private}/.mount_EpixNeAb0123/usr/bin/firefox/firefox"),
            self.sandbox_profile("/opt/epixnet/firefox/firefox"),
        )
        self.assertEqual(
            self.sandbox_profile(f"{private}/appimage_extracted_123abc/usr/bin/firefox/firefox"),
            self.sandbox_profile(f"{private}/appimage_extracted_987def/usr/bin/firefox/firefox"),
        )

    def test_no_appimage_rule_for_a_shared_folder(self):
        # An AppImage mounted or extracted where
        # another user can create a matching path (anything under /tmp) gets no
        # rule; the launcher points the user to the .deb or .rpm instead.
        for path in ("/tmp/.mount_EpixNeAb0123/usr/bin/firefox/firefox",
                     "/tmp/appimage_extracted_123abc/usr/bin/firefox/firefox",
                     "/var/tmp/.mount_EpixNeAb0123/usr/bin/firefox/firefox"):
            result = subprocess.run([
                "bash", str(HERE / "enable-sandbox.sh"), "--print-profile", "--firefox-path", path,
            ], capture_output=True, text=True)
            self.assertEqual(result.returncode, 3, path + result.stdout)
            self.assertNotIn("profile", result.stdout)
            self.assertIn(".deb", result.stderr)

    def test_apprun_relaunches_from_the_runtime_folder(self):
        runtime = self.private_folder()
        appdir = self.root / "mount"
        (appdir / "usr/bin").mkdir(parents=True)
        shutil.copy2(HERE / "AppRun", appdir / "AppRun")
        record = self.root / "calls"
        browser = appdir / "usr/bin/epix-browser"
        browser.write_text('#!/bin/sh\nprintf "browser TMPDIR=%s\\n" "${TMPDIR-unset}" >> "$RECORD"\n')
        browser.chmod(0o755)
        image = self.root / "EpixNet.AppImage"
        image.write_text('#!/bin/sh\nprintf "image TMPDIR=%s\\n" "$TMPDIR" >> "$RECORD"\n'
                         f'exec "{appdir}/AppRun" "$@"\n')
        image.chmod(0o755)
        env = {"PATH": os.environ["PATH"], "APPIMAGE": str(image), "XDG_RUNTIME_DIR": str(runtime),
               "TMPDIR": "/tmp", "RECORD": str(record)}
        subprocess.run([str(appdir / "AppRun")], env=env, check=True)
        self.assertEqual(record.read_text().splitlines(),
                         [f"image TMPDIR={runtime}", "browser TMPDIR=/tmp"])

    def test_native_profile_grants_no_world_writable_paths(self):
        # The deb/rpm hook installs the rule for /opt/epixnet only. A path any
        # local user can create (under /tmp) must not receive the userns grant.
        native = subprocess.check_output(
            ["bash", str(HERE / "enable-sandbox.sh"), "--print-profile"], text=True)
        hook = (HERE / "update-desktop.sh").read_text()
        hook_args = re.search(r"^\s*bash \S+/enable-sandbox\.sh(.*?)\|\|", hook, re.M).group(1).split()
        installed = subprocess.check_output(
            ["bash", str(HERE / "enable-sandbox.sh"), "--print-profile",
             *[arg for arg in hook_args if arg != "--if-needed"]], text=True)
        for profile in (native, installed, self.sandbox_profile("/opt/epixnet/firefox/firefox")):
            self.assertNotIn("tmp/", profile)
            self.assertIn("opt/epixnet/firefox/firefox", profile)

    def test_sandbox_rule_quotes_reserved_path_characters(self):
        profile = self.sandbox_profile('/tmp/space "quote" [a]*?@{x}\\path/firefox')
        self.assertIn(r'/tmp/space \"quote\" \[a\]\*\?\@\{x\}\\path/firefox{,-bin}', profile)

    def test_sandbox_rule_parses_with_apparmor4(self):
        # Match the install helper's prerequisites. Ubuntu 22.04 has a parser
        # but cannot compile the AppArmor 4 user-namespace permission rule.
        if not shutil.which("apparmor_parser") or not Path("/etc/apparmor.d/abi/4.0").is_file():
            self.skipTest("AppArmor 4 parser and policy ABI are not installed")
        rule = self.root / "rule"
        rule.write_text(self.sandbox_profile('/tmp/space "quote" [a]*?@{x}\\path/firefox'))
        result = subprocess.run(["apparmor_parser", "--skip-kernel-load", "--skip-read-cache", str(rule)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_sandbox_rule_rejects_invalid_paths(self):
        for path in ("relative/firefox", "/tmp/foo\nbar/firefox", "/tmp/foo/bash"):
            result = subprocess.run([
                "bash", str(HERE / "enable-sandbox.sh"), "--print-profile", "--firefox-path", path,
            ], capture_output=True)
            self.assertNotEqual(result.returncode, 0)

    def test_download_selects_correct_mozilla_architecture(self):
        script = self.root / "packaging/fetch-firefox-esr.sh"
        script.parent.mkdir()
        shutil.copy2(HERE.parent / "fetch-firefox-esr.sh", script)
        source = self.root / "source/firefox"
        source.mkdir(parents=True)
        elf(source / "firefox")
        elf(source / "libxul.so")
        archive = self.root / "fixture.tar.xz"
        with tarfile.open(archive, "w:xz") as tar:
            tar.add(source, arcname="firefox")
        bindir = self.root / "bin"
        bindir.mkdir()
        curl = bindir / "curl"
        curl.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CAPTURE"\n'
                        'while [ "$1" != "-o" ]; do shift; done\ncp "$ARCHIVE" "$2"\n')
        curl.chmod(0o755)
        env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"],
                   ARCHIVE=str(archive), CAPTURE=str(self.root / "url"))
        for arch, product in (("x86_64", "linux64"), ("aarch64", "linux64-aarch64")):
            subprocess.run(["bash", str(script), "linux"], env=dict(env, EPIX_ARCH=arch),
                           check=True, capture_output=True)
            self.assertIn("&os=" + product + "&", (self.root / "url").read_text())
        result = subprocess.run(["bash", str(script), "linux"], env=dict(env, EPIX_ARCH="i686"),
                                capture_output=True)
        self.assertNotEqual(result.returncode, 0)

    def test_linux_source_launcher_prepares_its_runtime_and_respects_an_override(self):
        repo = self.root / "source checkout"
        scripts = repo / "scripts"
        scripts.mkdir(parents=True)
        launcher = scripts / "run-browser.sh"
        shutil.copy2(HERE.parents[1] / "scripts/run-browser.sh", launcher)
        shutil.copytree(HERE, repo / "packaging/linux")
        shutil.copytree(HERE.parent / "firefox-addons", repo / "packaging/firefox-addons")
        assets = Path("crates/epix-browser/assets")
        shutil.copytree(HERE.parents[1] / assets, repo / assets)
        shutil.copytree(HERE.parents[1] / "shells/epix-theme", repo / "shells/epix-theme")
        fetch = repo / "packaging/fetch-firefox-esr.sh"
        fetch.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > fetch-args\n'
                         'mkdir -p packaging/firefox-esr/firefox\n'
                         'cp /bin/true packaging/firefox-esr/firefox/firefox\n'
                         'cp /bin/true packaging/firefox-esr/firefox/libxul.so\n')
        fetch.chmod(0o755)
        browser = self.root / "custom target/release/epix-browser"
        browser.parent.mkdir(parents=True)
        browser.write_text('#!/usr/bin/env python3\nimport json, os, sys\n'
                           'with open("browser-call", "x") as out:\n'
                           '    json.dump([os.environ.get("EPIX_FIREFOX"), sys.argv[1:]], out)\n')
        browser.chmod(0o755)
        cargo = self.root / "cargo"
        cargo.write_text('#!/usr/bin/env python3\nimport json, os, sys\n'
                         'with open("cargo-calls", "a") as out:\n'
                         '    print(json.dumps(sys.argv[1:]), file=out)\n'
                         'browser = os.environ["TEST_BROWSER"]\n'
                         'if sys.argv[1] == "run":\n'
                         '    os.execv(browser, [browser, *sys.argv[sys.argv.index("--") + 1:]])\n'
                         'for name in ("epix-browser", "evx-worker"):\n'
                         '    print(json.dumps({"reason": "compiler-artifact", "target": {"name": name, "kind": ["bin"]},\n'
                         '                      "executable": os.path.join(os.path.dirname(browser), name)}))\n'
                         'sys.exit(int(os.environ.get("TEST_CARGO_STATUS", "0")))\n')
        cargo.chmod(0o755)
        runtime = repo / "packaging/firefox-esr/firefox"
        external = self.root / "custom firefox"
        external.mkdir()
        shutil.copy2("/bin/true", external / "firefox")
        args = ["epix://talk.epix/", "argument with spaces"]
        uname = self.root / "uname"
        uname.write_text('#!/bin/sh\nprintf "%s\\n" "$TEST_OS"\n')
        uname.chmod(0o755)
        calls, launched, capture = (repo / name for name in ("cargo-calls", "browser-call", "fetch-args"))
        for host, override in (("Linux", False), ("Linux", True), ("Darwin", False)):
            with self.subTest(host=host, override=override):
                for output in (calls, launched, capture):
                    output.unlink(missing_ok=True)
                env = {"PATH": str(self.root) + os.pathsep + os.environ["PATH"], "TEST_OS": host,
                       "TEST_BROWSER": str(browser)}
                selected = external / "firefox" if override else runtime / "firefox"
                if override:
                    env["EPIX_FIREFOX"] = str(selected)
                subprocess.run(["bash", str(launcher), *args], cwd=self.root, env=env,
                               check=True, capture_output=True, text=True)
                build, *rest = map(json.loads, calls.read_text().splitlines())
                self.assertEqual(build[0], "build")
                self.assertTrue({"--release", "--locked"} <= set(build))
                packages = {name for flag, name in zip(build, build[1:]) if flag == "-p"}
                self.assertTrue({"epix-nmh", "evx-worker"} <= packages)
                if host == "Linux":
                    self.assertIn("epix-browser", packages)
                    self.assertIn("--message-format=json-render-diagnostics", build)
                    self.assertFalse(rest, "another Cargo command can change the unified feature graph")
                else:
                    launch, = rest
                    self.assertEqual(launch[0], "run")
                    self.assertTrue({"--release", "--locked", "epix-browser"} <= set(launch))
                self.assertEqual(json.loads(launched.read_text()), [str(selected) if host == "Linux" else None, args])
                if host == "Linux" and not override:
                    self.assertEqual(capture.read_text().splitlines(), ["linux", "--if-needed"])
                    self.assertTrue((runtime / "libepix-sandbox-probe.so").is_file())
                    self.assertTrue((runtime / "distribution/epix-addon-installer/manager.sys.mjs").is_file())
                    self.assertEqual((runtime / "distribution/epix-addon-installer/epix-address.js").read_bytes(),
                                     (repo / assets / "epix-address.js").read_bytes())
                    policy = json.loads((runtime / "distribution/policies.json").read_text())
                    self.assertIn("epix-ca.pem", policy["policies"]["Certificates"]["Install"])
                else:
                    self.assertFalse(capture.exists())
                    self.assertEqual(list(external.iterdir()), [external / "firefox"])

        # Cargo can report the browser artifact and still fail while building a helper.
        launched.unlink(missing_ok=True)
        failed = subprocess.run(["bash", str(launcher), *args], cwd=self.root, capture_output=True,
                                env=dict(env, TEST_OS="Linux", EPIX_FIREFOX=str(external / "firefox"),
                                         TEST_CARGO_STATUS="101"))
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse(launched.exists())

    def test_relocated_tar_desktop_entry_launches_paths_with_reserved_characters(self):
        bundle = self.root / 'Epix & Space % "quote" $dollar `tick` \\ slash'
        bundle.mkdir()
        installer = (HERE / "build-linux.sh").read_text().split("<<'INSTALL'\n", 1)[1].split("\nINSTALL", 1)[0]
        (bundle / "install.sh").write_text(installer)
        shutil.copy2(HERE / "epix.desktop", bundle / "epix.desktop")
        for size in (48, 64, 128, 256, 512):
            icon = bundle / f"icons/hicolor/{size}x{size}/apps/epix.png"
            icon.parent.mkdir(parents=True)
            shutil.copy2(HERE / f"icons/epix-{size}.png", icon)
        browser = bundle / "epix-browser"
        browser.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$EPIX_TEST_ARGUMENTS"\n')
        browser.chmod(0o755)
        env = dict(os.environ, HOME=str(self.root / "home"), XDG_DATA_HOME=str(self.root / "data"),
                   XDG_CONFIG_HOME=str(self.root / "config"), XDG_CACHE_HOME=str(self.root / "cache"),
                   EPIX_TEST_ARGUMENTS=str(self.root / "args"))
        subprocess.run(["bash", str(bundle / "install.sh")], env=env, check=True, capture_output=True)
        desktop = self.root / "data/applications/epix.desktop"
        subprocess.run(["desktop-file-validate", str(desktop)], check=True, capture_output=True)
        subprocess.run(["gio", "launch", str(desktop), "epix://talk.epix/"],
                       env=env, check=True)
        for _ in range(40):
            if (self.root / "args").exists():
                break
            time.sleep(0.05)
        self.assertEqual((self.root / "args").read_text().strip(), "epix://talk.epix/")
        self.assertFalse((self.root / "home/.local/share/applications").exists())


if __name__ == "__main__":
    unittest.main()
