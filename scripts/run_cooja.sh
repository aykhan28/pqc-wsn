#!/usr/bin/env bash
# Run one headless Cooja simulation of the pqc-wsn node (3-hop chain by default).
#
# Usage: scripts/run_cooja.sh <cfg> <mac> <seed> [extra gen_csc.py args...]
#
# Needs the prebuilt firmware build/fw/<cfg>_<mac>.cooja
# (scripts/run_experiments.py build). Output: logs/cooja/<cfg>_<mac>_s<seed>/
# (generated .csc, Cooja log, COOJA.testlog with the PQCW_* telemetry lines).
# Cooja runs in a memory-limited systemd scope. Exit status 0 iff TEST OK.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTIKI="$ROOT/third_party/contiki-ng"
JAVA="$ROOT/third_party/.gradle/jdks/eclipse_adoptium-25-amd64-linux.2/bin/java"
JAR="$CONTIKI/tools/cooja/build/install/cooja/lib/cooja-full.jar"
CFG="$1"; MAC="$2"; SEED="$3"; shift 3
RUN="$ROOT/logs/cooja/${CFG}_${MAC}_s${SEED}"
STAB=15; [ "$MAC" = tsch ] && STAB=30
mkdir -p "$RUN"

"$ROOT/.venv/bin/python" "$ROOT/scripts/gen_csc.py" \
  --firmware "$ROOT/build/fw/${CFG}_${MAC}.cooja" --stab "$STAB" -o "$RUN/sim.csc" "$@"

(cd "$RUN" && systemd-run --user --scope --quiet -p MemoryMax=1200M -p MemorySwapMax=0 \
  "$JAVA" -Xms64M -Xmx512M --enable-native-access=ALL-UNNAMED \
  -Dslf4j.provider=ch.qos.logback.classic.spi.LogbackServiceProvider \
  -cp "$JAR" org.contikios.cooja.Main --no-gui --contiki="$CONTIKI" --logdir="$RUN" \
  --random-seed="$SEED" "$RUN/sim.csc" > "$RUN/cooja.log" 2>&1) || true

if grep -q "TEST OK" "$RUN/cooja.log"; then
  echo "$CFG $MAC seed=$SEED: TEST OK ($(grep -c PQCW_ "$RUN/COOJA.testlog") telemetry lines)"
else
  echo "$CFG $MAC seed=$SEED: FAILED (see $RUN/cooja.log)" >&2
  exit 1
fi
