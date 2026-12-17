#!/bin/bash
# Development fallback for profiles without the Wi-Fi Aware capability.
# Keep the shipping Info.plist and entitlements untouched.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp EpixNet/Info.plist "$tmp/Info.plist"
plutil -remove WiFiAwareServices "$tmp/Info.plist"
cp EpixNet/EpixNet.entitlements "$tmp/Bluetooth.entitlements"
plutil -remove com\\.apple\\.developer\\.wifi-aware "$tmp/Bluetooth.entitlements"
xcodebuild -project EpixNet.xcodeproj -scheme EpixNet -configuration Debug \
  "$@" INFOPLIST_FILE="$tmp/Info.plist" CODE_SIGN_ENTITLEMENTS="$tmp/Bluetooth.entitlements" \
  'SWIFT_ACTIVE_COMPILATION_CONDITIONS=$(inherited) EPIX_NO_WIFI_AWARE' build
