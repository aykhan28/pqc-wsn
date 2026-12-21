#!/usr/bin/env bash
# Phase 3 integration smoke test: the four experimental systems on CSMA and
# TSCH over a 3-hop (4-node) Cooja chain, one seed each. Simulations run
# sequentially because Cooja builds every mote type in src/node/build.
#
# Usage: scripts/run_phase3_smoke.sh [seed]   (default 1)
# Output: logs/cooja_phase3_integration.log (all PQCW_* lines, prefixed by run)
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SEED="${1:-1}"
OUT="$ROOT/logs/cooja_phase3_integration.log"
: > "$OUT"
fail=0
for MAC in csma tsch; do
  for CFG in baseline_sig kem_auth_raw kem_auth_pqfrag full_adaptive; do
    if "$ROOT/scripts/run_cooja.sh" "$CFG" "$MAC" "$SEED"; then st=OK; else st=FAIL; fail=1; fi
    RUN="$ROOT/logs/cooja/${CFG}_${MAC}_s${SEED}"
    echo "RUN cfg=$CFG mac=$MAC seed=$SEED result=$st" >> "$OUT"
    grep "PQCW_" "$RUN/COOJA.testlog" 2>/dev/null | sed "s/^/[$CFG|$MAC] /" >> "$OUT"
  done
done
echo "integration log: $OUT ($(wc -l < "$OUT") lines)"
exit $fail
