#!/bin/bash
# Run the actual wire codecs, stream adapters and UniFFI pump without radios.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
run_test() {
  swiftc -swift-version 5 -warnings-as-errors -parse-as-library \
    "EpixBrowser/$1.swift" "tests/$2.swift" "${@:3}" -o "$tmp/$2"
  "$tmp/$2"
}
run_test BleMeshTransport BleMeshTests EpixBrowser/WifiUpgrade.swift
run_test WifiAwareMeshTransport WifiAwareMeshTests
run_test NearbyRelay NearbyRelayTests
