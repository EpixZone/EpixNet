#!/bin/bash
# Build the disposable EVX test app without a staged wallet or bridge libraries.
set -euo pipefail
cd "$(dirname "$0")/../../.."

# Fail before the Rust build if the active developer tools lack Simulator.
xcrun --sdk iphonesimulator --show-sdk-path >/dev/null
xcrun --find simctl >/dev/null
export IPHONEOS_DEPLOYMENT_TARGET=17.0
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_INCREMENTAL=0
export EPIX_WALLET_SKIP=1

cargo build --locked --release -p epix-ffi --no-default-features --target aarch64-apple-ios-sim
cargo run --locked -p epix-ffi --no-default-features --features cli --bin uniffi-bindgen -- \
  generate --library target/aarch64-apple-ios-sim/release/libepix_ffi.a \
  --language swift --out-dir ios/Generated --no-format
cargo build --locked -p epix-edx -p epix-evx --example mobile_peer --example mobile_seed
python3 shells/ios/tests/run-evx-simulator.py
