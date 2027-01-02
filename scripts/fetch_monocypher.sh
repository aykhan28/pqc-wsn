#!/usr/bin/env bash
# Fetch and verify Monocypher 4.0.3 into third_party/monocypher/ (git-ignored).
# Usage: scripts/fetch_monocypher.sh [--test]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/third_party/monocypher"
VER="4.0.3"
URL="https://monocypher.org/download/monocypher-${VER}.tar.gz"
TAR_SHA256="8cc9bc341a66249016db9bd70e9142d8d0aef9945973744b1ac05dbc55d8ee66"

verify_files() {
  (cd "$DEST" && sha256sum -c - <<'EOF'
57eb914fc88136119bd41655cccb8c250048bf54d470540625186f8ab16f64be  src/monocypher.c
c494da712122da7ff679fdcf318a5317e84972b6c950fe9d896212947797facd  src/monocypher.h
60fce3578fb00b00da96490653d993c4cb427b1e1be38183285c66e04d22cc18  src/optional/monocypher-ed25519.c
abc4fad381879f5c29176ebe014b9189956b3dfe0a3e36459b6990bc57212380  src/optional/monocypher-ed25519.h
5f8360e4c06ddcc584bdb4b210c6af824c4bb301e6a9a521869b6d90795ca4b3  LICENCE.md
EOF
  )
}

if [[ ! -f "$DEST/src/monocypher.c" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  echo "Downloading Monocypher ${VER} from ${URL} ..."
  curl -fsSL -o "$tmp/monocypher-${VER}.tar.gz" "$URL"
  echo "${TAR_SHA256}  $tmp/monocypher-${VER}.tar.gz" | sha256sum -c -
  mkdir -p "$DEST"
  tar -xzf "$tmp/monocypher-${VER}.tar.gz" --strip-components=1 -C "$DEST"
fi

verify_files

if [[ "${1:-}" == "--test" ]]; then
  make -C "$DEST" test
  make -C "$DEST" clean
fi
echo "Monocypher ${VER} ready and verified in ${DEST}."
