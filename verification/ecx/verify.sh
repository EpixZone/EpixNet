#!/usr/bin/env bash
# Build pinned CLI-only ProVerif in a temporary directory. Z3 comes from
# Ubuntu. Never install build products or use the repository as a solver cache.
set -euo pipefail
here="$(cd -- "$(dirname -- "$0")" && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
sha=4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4
curl --proto '=https' --proto-redir '=https' --retry 2 --max-time 60 -fsSL \
    "https://opam.ocaml.org/cache/sha256/48/$sha" -o proverif.tar.gz
echo "$sha  proverif.tar.gz" | sha256sum --check -
tar xzf proverif.tar.gz
cd proverif2.05
./build -nointeract
export PATH="$PWD:$PATH"
z3 --version
python3 -I "$here/check.py"
