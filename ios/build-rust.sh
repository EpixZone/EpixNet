#!/bin/bash
# Build the Rust node (epix-ffi) for the active iOS platform and generate the
# Swift bindings the app compiles against.
#
# Invoked by the EpixNet Xcode target as its first build phase (Xcode sets
# PLATFORM_NAME). Runs standalone too:
#
#   PLATFORM_NAME=iphonesimulator ios/build-rust.sh
#   PLATFORM_NAME=iphoneos        ios/build-rust.sh
set -euo pipefail

cd "$(dirname "$0")/.." # repo root

# Debug can use a local source build. Release must use the immutable wallet
# revision and real legal-page configuration before it can become a candidate.
if [ "${CONFIGURATION:-Debug}" = "Release" ]; then
  python3 scripts/check-mobile-wallet.py shells/wallet-ext --release
else
  python3 scripts/check-mobile-wallet.py shells/wallet-ext
fi

PLATFORM="${PLATFORM_NAME:-iphonesimulator}"
case "$PLATFORM" in
  iphonesimulator) TRIPLE=aarch64-apple-ios-sim ;;
  iphoneos)        TRIPLE=aarch64-apple-ios ;;
  *) echo "error: unsupported PLATFORM_NAME '$PLATFORM'" >&2; exit 1 ;;
esac

# Xcode's script environment points the C toolchain at the iOS SDK, which
# breaks the HOST builds cargo also needs (build scripts, proc-macros).
# Cargo locates the iOS SDK itself via xcrun, so scrub the injected bits.
unset SDKROOT CPATH LIBRARY_PATH

# cargo/rustup live outside Xcode's PATH.
export PATH="$HOME/.cargo/bin:$PATH"

# Keep the whole Rust link (including the cdylib crate-type) on one minimum
# OS version; rustc's default (iOS 10) is older than the C deps support.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"

rustup target add "$TRIPLE" >/dev/null 2>&1 || true

# Release: debug builds of the deep async stacks (Tor, reqwest) overflow
# thread stacks on iOS.
#
# Explicit feature list (matches epix-ffi's default plus bridges, so the iOS
# release restriction is legible and can't drift): the iOS binary is built
# WITHOUT the `bittorrent` feature (media engine AND tracker discovery).
# This alone does not establish App Store compliance: content rights still
# apply, including when magnet-referenced media uses HTTPS web seeds. Do NOT
# add `bittorrent` here - the Android build (docs/install/android.md) is where
# it belongs. CI checks both the engine dependency and discovery features.
#
# `mesh` and `local-discovery` are included: they are the only transports that
# work with no internet, and both are config-gated off, so the shipped app
# spawns neither until the user enables it in Config. `local-discovery` also
# needs NSLocalNetworkUsageDescription in Info.plist or iOS silently drops the
# broadcasts.
cargo build -p epix-ffi --release --target "$TRIPLE" \
  --locked --no-default-features --features tor,i2p-embedded,bridges,mesh,local-discovery

# Swift bindings, generated from the metadata baked into the built library.
# The generator is a macOS executable. Xcode's active platform is iOS even
# after unsetting SDKROOT, so give its host C dependencies an explicit SDK.
SDKROOT="$(xcrun --sdk macosx --show-sdk-path)" \
cargo run -q --locked -p epix-ffi --no-default-features --features cli --bin uniffi-bindgen -- \
  generate --library "target/$TRIPLE/release/libepix_ffi.a" \
  --language swift --out-dir ios/Generated
