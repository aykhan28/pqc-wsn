#!/usr/bin/env bash
# Run one headless Cooja simulation of the pqc-wsn node.
#
# Usage: scripts/run_cooja.sh <cfg> <mac> <seed> [extra gen_csc.py args...]
#
# Output: logs/cooja/<cfg>_<mac>_s<seed>/ (generated .csc, Cooja log, COOJA.testlog
# with the PQCW_* telemetry lines). Exit status 0 iff Cooja reports TEST OK.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTIKI="$ROOT/third_party/contiki-ng"
CFG="$1"; MAC="$2"; SEED="$3"; shift 3
RUN="$ROOT/logs/cooja/${CFG}_${MAC}_s${SEED}"
mkdir -p "$RUN"

"$ROOT/.venv/bin/python" "$ROOT/scripts/gen_csc.py" --cfg "$CFG" --mac "$MAC" \
  -o "$RUN/sim.csc" "$@"

export GRADLE_USER_HOME="$ROOT/third_party/.gradle"
"$CONTIKI/tools/cooja/gradlew" --no-watch-fs -q -p "$CONTIKI/tools/cooja" run \
  -Dslf4j.provider=ch.qos.logback.classic.spi.LogbackServiceProvider \
  --args="--no-gui --contiki=$CONTIKI --logdir=$RUN --random-seed=$SEED $RUN/sim.csc" \
  > "$RUN/cooja.log" 2>&1 || true

if grep -q "TEST OK" "$RUN/cooja.log"; then
  echo "$CFG $MAC seed=$SEED: TEST OK ($(grep -c PQCW_ "$RUN/COOJA.testlog") telemetry lines)"
else
  echo "$CFG $MAC seed=$SEED: FAILED (see $RUN/cooja.log)" >&2
  exit 1
fi
