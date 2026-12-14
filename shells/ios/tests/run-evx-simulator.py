#!/usr/bin/env python3
"""Exercise a signed job on a fresh iPhone simulator with a local EDX peer.

The simulator cannot deliver BGProcessingTask requests. Typecheck Apple's real
API first, then substitute task delivery only in a disposable test app.
Requires an Apple Silicon Mac with Xcode and a matching iOS simulator runtime.
Run from the repository root with a built simulator staticlib and Swift bindings.
"""
from contextlib import closing
import json
from pathlib import Path
import plistlib
import runpy
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SIM = runpy.run_path(str(HERE / "run-native-startup-ui.py"))
BUNDLE = "zone.epix.evxfixture"
EXAMPLES = ROOT / "target/debug/examples"
GENERATED = ROOT / "ios/Generated"
LIB = ROOT / "target/aarch64-apple-ios-sim/release"
LIFECYCLE = HERE.parent / "EpixBrowser/NodeLifecycle.swift"


def compile_app(output):
    sdk = SIM["command"](output, "xcrun", "--sdk", "iphonesimulator", "--show-sdk-path")
    app = output / "EVXFixture.app"
    app.mkdir()
    info = {
        "CFBundleIdentifier": BUNDLE, "CFBundleExecutable": "EVXFixture",
        "CFBundleName": "EVX Fixture", "CFBundlePackageType": "APPL",
        "CFBundleVersion": "1", "CFBundleShortVersionString": "1.0",
        "LSRequiresIPhoneOS": True, "MinimumOSVersion": "17.0", "UIDeviceFamily": [1],
        "UILaunchScreen": {},
    }
    (app / "Info.plist").write_bytes(plistlib.dumps(info))
    swiftc = [
        "xcrun", "--sdk", "iphonesimulator", "swiftc", "-swift-version", "5",
        "-parse-as-library", "-sdk", sdk, "-target", "arm64-apple-ios17.0-simulator",
        "-module-cache-path", str(output / "cache"), "-import-objc-header",
        str(GENERATED / "epix_ffiFFI.h"), str(GENERATED / "epix_ffi.swift"),
    ]
    shell = sorted(str(path) for path in LIFECYCLE.parent.glob("*.swift"))
    SIM["command"](output, *swiftc, "-typecheck", *shell, timeout=300)
    source = output / "NodeLifecycle.swift"
    source.write_text(LIFECYCLE.read_text().replace("import BackgroundTasks", ""))
    bridges = ["-L", str(LIB), "-lepix_snowflake"] if (LIB / "libepix_snowflake.a").exists() else []
    SIM["command"](
        output, *swiftc, str(source), str(HERE / "EVXTestScheduler.swift"),
        str(HERE / "EVXSimulatorApp.swift"), str(LIB / "libepix_ffi.a"),
        *bridges, "-liconv", "-lresolv", "-lz", "-framework", "CoreFoundation",
        "-framework", "Network", "-framework", "Security", "-framework", "SystemConfiguration", "-framework", "UIKit",
        "-o", str(app / "EVXFixture"), timeout=300,
    )
    return app


def wait_result(path):
    deadline = time.monotonic() + 120
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(0.25)
    return json.loads(path.read_text())


def exercise(output, app, udid):
    def sim(command, *options):
        return SIM["command"](output, "xcrun", "simctl", command, udid, *options, timeout=300)

    sim("boot")
    sim("bootstatus", "-b")
    sim("install", str(app))
    container = Path(sim("get_app_container", BUNDLE, "data"))
    data = container / "Library/Application Support"
    # Use a fresh profile in a simulator created by this invocation only.
    result = container / "Documents/wake.json"
    database = data / "private/evx/state.sqlite"
    def journal():
        return closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True))

    # Keep loopback reserved but refuse connections for the first delivery.
    with socket.socket() as hold:
        hold.bind(("127.0.0.1", 0))
        port = str(hold.getsockname()[1])
        seed = output / "seed"
        xite = subprocess.check_output([EXAMPLES / "mobile_seed", seed, port], text=True).strip().splitlines()[-1]
        shutil.copytree(seed, data, dirs_exist_ok=True)
        sim("launch", BUNDLE)
        wake = wait_result(result)
        assert wake == {"success": False, "rescheduled": True}, wake
        with journal() as db:
            assert db.execute("SELECT COUNT(*) FROM invocations").fetchone() == (0,)
            assert db.execute("SELECT last_slot, failures, enabled, paused_reason FROM jobs "
                              "WHERE xite=?", (xite,)).fetchall() == [(None, 0, 1, None)]
        sim("terminate", BUNDLE)
        result.unlink()
    capture = output / "captures"
    peer = subprocess.Popen([EXAMPLES / "mobile_peer", capture, port],
                            stdout=subprocess.PIPE, text=True)
    try:
        endpoint = peer.stdout.readline().strip()
        if endpoint != f"Listening on 127.0.0.1:{port}":
            raise RuntimeError(f"Peer failed to start: {endpoint}")
        sim("launch", BUNDLE)
        wake = wait_result(result)
        assert wake == {"success": True, "rescheduled": True}, wake
        with journal() as db:
            rows = db.execute("SELECT r.trigger, r.status, i.response FROM runs r "
                              "JOIN invocations i USING (xite, occurrence) WHERE r.xite=?", (xite,)).fetchall()
            assert len(rows) == 1 and rows[0][:2] == ("job", "ok"), rows
            assert json.loads(rows[0][2])["value"] == 42
            # The process remains runnable. No second slot may execute
            # before the OS supplies a new opportunity.
            due = db.execute("SELECT next_due_unix FROM jobs WHERE xite=?", (xite,)).fetchone()[0]
            assert -5 <= due - time.time() <= 65, due
            time.sleep(max(0, due - time.time()) + 4)
            assert db.execute("SELECT COUNT(*) FROM runs").fetchone() == (1,)
        sim("terminate", BUNDLE)
        result.unlink()
        sim("launch", BUNDLE)
        assert wait_result(result)["success"]
        with journal() as db:
            assert db.execute("SELECT COUNT(DISTINCT occurrence) FROM runs "
                              "WHERE trigger='job' AND status='ok'").fetchone() == (2,)
    finally:
        peer.terminate()
        log = peer.communicate(timeout=10)[0]
    assert f'PEX "{xite}"' in log, log
    print("Passed peer outage, two signed EVX runs and an idle interval on iOS Simulator")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="epix-evx-ios-") as tmp:
        out = Path(tmp)
        application = compile_app(out)
        device = SIM["select_device"](out)
        try:
            exercise(out, application, device)
        finally:
            try:
                SIM["command"](out, "xcrun", "simctl", "shutdown", device, check=False)
            finally:
                SIM["command"](out, "xcrun", "simctl", "delete", device)
