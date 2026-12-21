#!/usr/bin/env bash
# Exercise detach and conversion failures without mounting a disk image.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/finish-dmg.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export PATH="$PWD:$PATH"

cat > hdiutil <<'STUB'
#!/usr/bin/env bash
set -eu
echo "$1" >> calls
if [[ $1 == detach ]]; then
  case $scenario in
    stuck) exit 16 ;;
    force) [[ $2 == "/Volumes/EpixNet 1" && ${3:-} == -force ]] ;;
  esac
  exit
fi
[[ $1 == convert && $2 == "source image.dmg" ]]
output=${!#}
[[ ! -f $output || " $* " == *" -ov "* ]]
if [[ $scenario == permanent ]]; then
  echo "hdiutil: convert failed - No space left on device" >&2
  exit 28
fi
if [[ $scenario == busy || ( $scenario == transient && ! -f attempted ) ]]; then
  touch attempted
  echo partial > "$output"
  echo "hdiutil: convert failed - Resource temporarily unavailable" >&2
  exit 35
fi
echo complete > "$output"
STUB
printf '#!/bin/sh\necho "sleep $1" >> calls\n' > sleep
chmod +x hdiutil sleep

check() {
  local scenario=$1 expected=$2 sequence=$3 result=0
  echo "Testing $scenario"
  : > calls
  rm -f attempted "final image.dmg"
  scenario="$scenario" bash "$script" /dev/test "/Volumes/EpixNet 1" \
    "source image.dmg" "final image.dmg" 2>log || result=$?
  [[ $result == "$expected" && $(paste -sd, calls) == "$sequence" ]] || {
    cat calls log >&2
    echo "Expected exit $expected and $sequence, got exit $result" >&2
    exit 1
  }
  if [[ $expected == 0 ]]; then
    [[ $(cat "final image.dmg") == complete ]]
  else
    [[ ! -e "final image.dmg" ]]
  fi
  [[ -z $(find . -name '.convert.*') ]]
}

check normal 0 'detach,convert'
check force 0 'detach,sleep 2,detach,detach,convert'
check stuck 16 'detach,sleep 2,detach,detach'
check transient 0 'detach,convert,sleep 1,convert'
check busy 35 'detach,convert,sleep 1,convert,sleep 2,convert,sleep 4,convert,sleep 8,convert'
check permanent 28 'detach,convert'
grep -q 'No space left on device' log
