#!/usr/bin/env python3
"""Test scheduled EVX and signed delivery against a real loopback EDX peer.

Run without arguments on a Mac or Linux host. For ARM64 Android configure
the usual NDK toolchain, then pass --android emulator-5554. The guest uses
a temporary profile and offline feed responses on both platforms.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def build(command, package, *args):
    result = subprocess.run(
        ["cargo", command, "--locked", "-p", package,
         "--message-format=json-render-diagnostics", *args],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, check=True,
    )
    binaries = [item["executable"] for item in map(json.loads, result.stdout.splitlines())
                if item.get("executable")]
    if len(binaries) != 1:
        raise RuntimeError(f"Unexpected artifacts for {package}: {binaries}")
    return binaries[0]


def check(log):
    print(log, end="")
    # Other tests use the same peer for signed calculations. Only a PEX for
    # the publisher's own xite can satisfy the publication precondition.
    lines = log.splitlines()
    updates = [line for line in lines if line.startswith("Update ")]
    if len(updates) != 1:
        raise RuntimeError("Expected exactly one publication")
    xite = updates[0].split(" ", 2)[1]
    if not xite or f"PEX {xite}" not in lines[:lines.index(updates[0])]:
        raise RuntimeError("Expected a peer exchange for the publishing xite before its update")


def host():
    # Scope mobile_evx to the service. No global RUSTFLAGS or forged target OS.
    suite = build("rustc", "epix-evx", "--lib", "--profile", "test",
                  "--", "--cfg", "mobile_evx")
    peer = build("build", "epix-edx", "--example", "mobile_peer")
    with tempfile.TemporaryDirectory() as root:
        capture = Path(root) / "capture"
        proc = subprocess.Popen([peer, str(capture), "0"], text=True, stdout=subprocess.PIPE)
        try:
            ready = proc.stdout.readline().strip()
            if not ready.startswith("Listening on 127.0.0.1:"):
                raise RuntimeError(f"Peer failed to start: {ready!r}")
            subprocess.run(
                [suite, "mobile_tests::", "--nocapture"], cwd=ROOT,
                env=dict(os.environ, EVX_TEST_PEER=ready.split()[-1], EVX_TEST_CAPTURE=str(capture)),
                check=True, timeout=90,
            )
        finally:
            proc.terminate()
            log, _ = proc.communicate(timeout=10)
        check(log)


def android(serial):
    def adb(*args, **kwargs):
        return subprocess.run(
            ["adb", "-s", serial, *args], text=True, check=True,
            stdout=subprocess.PIPE, timeout=180, **kwargs,
        ).stdout

    if adb("shell", "getprop", "ro.kernel.qemu").strip() != "1":
        raise RuntimeError("Expected a disposable Android emulator")
    target = ["--target", "aarch64-linux-android"]
    peer = build("build", "epix-edx", "--example", "mobile_peer", *target)
    suite = build("test", "epix-evx", "--lib", "--no-run", *target)
    root = adb("shell", "mktemp -d /data/local/tmp/evx.XXXXXX").strip()
    if not re.fullmatch(r"/data/local/tmp/evx\.[a-zA-Z0-9]{6}", root):
        raise RuntimeError(f"Unexpected temporary directory: {root!r}")
    try:
        for binary, name in [(suite, "suite"), (peer, "peer")]:
            adb("push", binary, f"{root}/{name}")
        log = adb("shell", "-T", f"cd {root} && sh -e", input="""
            export TMPDIR="$PWD" HOME="$PWD" EVX_TEST_CAPTURE="$PWD/capture"
            chmod 700 suite peer
            ./peer "$EVX_TEST_CAPTURE" 0 >peer.log &
            child=$!
            trap 'kill "$child" 2>/dev/null || true' EXIT
            for i in $(seq 1 100); do
                grep -q '^Listening on ' peer.log && break
                sleep 0.1
            done
            export EVX_TEST_PEER=$(head -n 1 peer.log | cut -d " " -f 3)
            ./suite mobile_tests:: --nocapture >&2
            cat peer.log
        """)
        check(log)
    finally:
        adb("shell", "rm", "-rf", root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--android", metavar="EMULATOR_SERIAL")
    args = parser.parse_args()
    if args.android:
        android(args.android)
    else:
        host()
