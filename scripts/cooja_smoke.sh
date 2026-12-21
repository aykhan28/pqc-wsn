#!/usr/bin/env bash
# Headless Cooja smoke test: 2 Cooja (native) motes, 1-hop IPv6/UDP unicast
# (Contiki-NG test 07-simulation-base/08-ipv6-unicast.csc).
#
# Uses only the isolated toolchain under third_party/; the Gradle cache is kept in
# third_party/.gradle. Full output goes to logs/cooja_smoke.log, the Cooja test log
# to logs/cooja_smoke/COOJA.testlog. Exit status 0 iff Cooja reports TEST OK.
#
# Usage: scripts/cooja_smoke.sh [seed]   (default seed: 1)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTIKI="$ROOT/third_party/contiki-ng"
SEED="${1:-1}"
SIM="$CONTIKI/tests/07-simulation-base/08-ipv6-unicast.csc"
LOGDIR="$ROOT/logs/cooja_smoke"
LOG="$ROOT/logs/cooja_smoke.log"

export GRADLE_USER_HOME="$ROOT/third_party/.gradle"
mkdir -p "$LOGDIR"

"$CONTIKI/tools/cooja/gradlew" --no-watch-fs -p "$CONTIKI/tools/cooja" run \
  -Dslf4j.provider=ch.qos.logback.classic.spi.LogbackServiceProvider \
  --args="--no-gui --contiki=$CONTIKI --logdir=$LOGDIR --random-seed=$SEED $SIM" \
  > "$LOG" 2>&1 || true

echo "log: $LOG ($(wc -l < "$LOG") lines)"
if grep -q "TEST OK" "$LOG"; then
  echo "Cooja smoke test (seed $SEED): TEST OK"
else
  echo "Cooja smoke test (seed $SEED): FAILED" >&2
  exit 1
fi
