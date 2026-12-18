#!/usr/bin/env python3
"""Run the debug app's real EVX scheduler on a fresh ARM64 Android emulator.

From the repository root, with adb and aapt2 on PATH:
  cargo build --locked -p epix-edx --example mobile_peer -p epix-evx --example mobile_seed
  python3 shells/android/tests/run-evx-emulator.py --serial emulator-5554 --apk PATH

The emulator must not have EpixNet installed. This test creates a disposable
profile, exercises a peer outage and a cold JobService wake, then removes only
its own installation. Pass --wait-for-os to wait for natural JobScheduler
dispatch or --wait-for-retry to accelerate only the first wake. The default
accelerates both dispatches while still running the real job.
"""
import argparse
import io
import json
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import time

APP = "zone.epix.app"
JOB = "4544088"
# Android may keep even a forced job pending while another service occupies
# the only background slot on a low-memory emulator.
DISPATCH_TIMEOUT = 300
ROOT = Path(__file__).resolve().parents[3]


def wait_for(description, predicate, seconds=90):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = predicate()
        if result:
            return result
        time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {description}")


def runs(adb):
    """Read the closed or sleeping job's journal, including uncheckpointed WAL rows."""
    raw = adb("exec-out", "run-as", APP, "tar", "-C", "files/private/evx", "-cf", "-", ".")
    with tempfile.TemporaryDirectory() as folder:
        database = Path(folder) / "state.sqlite"
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            for member in archive:
                if not member.isfile():
                    continue
                name = Path(member.name).name
                if name in ("state.sqlite", "state.sqlite-wal"):
                    (database.parent / name).write_bytes(archive.extractfile(member).read())
        with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
            return connection.execute(
                "SELECT i.response, r.trigger, j.last_slot, i.occurrence FROM jobs j "
                "LEFT JOIN invocations i USING (xite) LEFT JOIN runs r USING (xite, occurrence) "
                "WHERE j.program = 'calc' AND j.job = 'sync' AND j.enabled = 1 "
                "AND j.paused_reason IS NULL AND j.failures = 0"
            ).fetchall()


def test(args, directory):
    def adb(*parts, data=None, check=True):
        return subprocess.run(
            ["adb", "-s", args.serial, *parts], input=data,
            stdout=subprocess.PIPE, stderr=None if check else subprocess.PIPE,
            check=check, timeout=240,
        ).stdout

    def shell(*parts, check=True):
        return adb("shell", *parts, check=check).decode().strip()

    def state():
        return shell("cmd", "jobscheduler", "get-job-state", APP, JOB, check=False)

    def visible():
        return f"|{APP}|{JOB}|" in shell("cmd", "notification", "list")

    def disconnected_done():
        if args.deny_notifications and visible():
            raise RuntimeError("Unexpected notification without permission")
        return "waiting" in state()

    def dispatch():
        if not args.wait_for_os and "active" not in state():
            print(shell("cmd", "jobscheduler", "run", "-f", APP, JOB), flush=True)

    manifest = subprocess.check_output(["aapt2", "dump", "badging", args.apk], text=True)
    if f"package: name='{APP}'" not in manifest or "application-debuggable" not in manifest:
        raise RuntimeError("Expected a debuggable EpixNet APK")
    if shell("getprop", "ro.kernel.qemu") != "1":
        raise RuntimeError("Expected a disposable Android emulator")
    if args.deny_notifications and int(shell("getprop", "ro.build.version.sdk")) < 33:
        raise RuntimeError("The notification permission requires Android 13 or later")
    if f"package:{APP}" in shell("pm", "list", "packages", "-u", APP).splitlines():
        raise RuntimeError(f"{APP} already exists. Use a fresh emulator.")
    profile = directory / "profile"
    # Reserve a loopback port without listening. No process can answer during the
    # disconnected phase, even when two tests run on the same host.
    hold = socket.socket()
    hold.bind(("127.0.0.1", 0))
    port = str(hold.getsockname()[1])
    xite = subprocess.check_output(
        [args.examples / "mobile_seed", profile, port], text=True,
    ).strip().splitlines()[-1]
    if not re.fullmatch(r"epix1[a-z0-9]+", xite):
        raise RuntimeError("The fixture did not report a xite address")
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for child in profile.iterdir():
            archive.add(child, arcname=child.name)
    peer = None
    installed = False
    endpoint = "tcp:" + port
    adb("reverse", "--no-rebind", endpoint, endpoint)
    try:
        adb("install", "--no-incremental", str(args.apk))
        installed = True
        if not args.deny_notifications and int(shell("getprop", "ro.build.version.sdk")) >= 33:
            shell("pm", "grant", APP, "android.permission.POST_NOTIFICATIONS")
        shell("run-as", APP, "mkdir", "-p", "files")
        shell("run-as", APP, "chmod", "0700", "files")
        adb("shell", "-T", "run-as", APP, "tar", "-C", "files", "-xof", "-", data=data.getvalue())
        shell("am", "start", "-W", "-n", APP + "/.MainActivity", "-a",
              "android.intent.action.VIEW", "-d", f"epix://{xite}/")
        wait_for("native startup", lambda: shell(
            "run-as", APP, "test", "-f", "files/native-stderr.log", "&&", "echo", "started",
            check=False) == "started")
        shell("input", "keyevent", "HOME")
        wait_for("a scheduled wake", lambda: set(state().split()) & {"waiting", "ready", "active"})
        dispatch()
        wait_for("the disconnected job to start", lambda: "active" in state(),
                 DISPATCH_TIMEOUT)
        if not args.deny_notifications:
            wait_for("the EVX status icon", visible, 10)
        wait_for("retry after peer outage", disconnected_done, 150)
        wait_for("the EVX status icon to clear", lambda: not visible(), 10)
        if runs(adb) != [(None, None, None, None)]:
            raise RuntimeError("A missing peer consumed or disabled the pending job")
        print("PASS: peer outage retained the pending job", flush=True)
        shell("am", "kill", APP)
        wait_for("the app to exit", lambda: not shell("pidof", APP, check=False))
        output = directory / "peer.log"
        hold.close()
        with output.open("w") as log:
            peer = subprocess.Popen(
                [args.examples / "mobile_peer", directory / "capture", port],
                stdout=log, stderr=subprocess.STDOUT,
            )
        wait_for("the test peer", lambda: "Listening on" in output.read_text(), 10)
        if not args.wait_for_retry:
            dispatch()
        wait_for("an EDX handshake and peer exchange",
                 lambda: f'PEX "{xite}"' in output.read_text(), DISPATCH_TIMEOUT)
        wait_for("the next scheduled wake", lambda: "waiting" in state())
        results = runs(adb)
        if not results or not all(
            response and (result := json.loads(response)).get("status") == "ok"
            and result.get("value") == 42 and result.get("occurrence") == occurrence
            and trigger == "job" and slot is not None
            for response, trigger, slot, occurrence in results
        ):
            raise RuntimeError(f"Unexpected EVX journal: {results}")
        wait_for("job notification removal", lambda: not visible(), 10)
        print("PASS: a cold Android wake contacted the peer, ran calc, and released the job")
    finally:
        hold.close()
        if peer:
            peer.terminate()
            peer.wait(timeout=10)
        adb("reverse", "--remove", endpoint)
        if installed:
            adb("uninstall", APP)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--wait-for-os", action="store_true", help="Do not force OS dispatch")
    parser.add_argument("--wait-for-retry", action="store_true", help="Leave retry dispatch to Android")
    parser.add_argument("--deny-notifications", action="store_true", help="API 33+ only")
    parser.add_argument("--examples", type=Path, default=ROOT / "target/debug/examples")
    with tempfile.TemporaryDirectory(prefix="evx-android-") as temporary:
        test(parser.parse_args(), Path(temporary))
