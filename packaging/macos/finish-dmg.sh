#!/usr/bin/env bash
# Detach the Finder layout image and compress it for distribution.
set -euo pipefail
device=$1
mount_point=$2
source_image=$3
installer=$4

# Give Finder time to release the volume before resorting to a forced
# detach. A mounted image must never advance to conversion.
if ! hdiutil detach "$device" >/dev/null; then
  sleep 2
  hdiutil detach "$device" >/dev/null || hdiutil detach "$mount_point" -force >/dev/null
fi

# DiskImages can briefly hold the file open even after a successful eject.
# Keep partial output private, including when the last attempt fails.
work=$(mktemp -d "$(dirname "$installer")/.convert.XXXXXX")
trap 'rm -rf "$work"' EXIT
for delay in 1 2 4 8 0; do
  if error=$(LC_ALL=C hdiutil convert "$source_image" -format UDZO -imagekey zlib-level=9 \
      -ov -o "$work/installer.dmg" 2>&1 >/dev/null); then
    mv "$work/installer.dmg" "$installer"
    exit 0
  else
    status=$?
  fi
  echo "$error" >&2
  if [[ $delay == 0 || ( $error != *"Resource temporarily unavailable"* && $error != *"Resource busy"* ) ]]; then
    exit "$status"
  fi
  echo "Retrying DMG conversion in ${delay}s" >&2
  sleep "$delay"
done
