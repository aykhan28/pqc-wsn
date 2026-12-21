#!/usr/bin/env bash
# Prove the lemmas of formal/kem_auth.spthy one at a time, each inside a
# memory-limited cgroup scope (tamarin-prover and its maude child together),
# so that a diverging proof search is killed alone instead of exhausting the
# host memory. The [reuse] helper lemmas are proved first: the main lemmas
# rely on them.
#
# Usage: scripts/prove_kem_auth.sh [lemma ...]   (default: 4 helper + 8 main lemmas)
# Env:   HEAP (GHC heap, default 3g), MEM (cgroup memory limit incl. maude, default 4G), TMO (seconds per lemma, default 1800)
# Output: logs/tamarin_lemma_<lemma>.log, one summary line per lemma on stdout.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$ROOT/third_party/bin:$PATH"
HEAP="${HEAP:-3g}"
MEM="${MEM:-4G}"   # cgroup limit for tamarin-prover + maude together
TMO="${TMO:-1800}"
LEMMAS=("$@")
[ ${#LEMMAS[@]} -eq 0 ] && LEMMAS=(ltk_secret eph_secret ks_secret ki_secret ks_used_secret prkI_secret confI_origin confR_origin executable secrecy pfs_I pfs_R auth_R_to_I auth_I_to_R auth_I_to_R_inj kci_I kci_R downgrade no_reject_downgrade)
mkdir -p "$ROOT/logs"
for L in "${LEMMAS[@]}"; do
  s=$(date +%s)
  # Run inside formal/: lemma-level oracles (heuristic=O) are resolved
  # relative to the working directory.
  (cd "$ROOT/formal" && systemd-run --user --scope --quiet -p MemoryMax="$MEM" -p MemorySwapMax=0 \
    timeout "$TMO" tamarin-prover --derivcheck-timeout=0 --prove="$L" kem_auth.spthy \
    +RTS -N2 -M"$HEAP" -RTS > "$ROOT/logs/tamarin_lemma_$L.log" 2>&1)
  rc=$?
  res=$(grep -E "^  $L \(" "$ROOT/logs/tamarin_lemma_$L.log" | head -1 | sed 's/^ *//')
  echo "$L rc=$rc t=$(( $(date +%s) - s ))s ${res:-no result}"
done
