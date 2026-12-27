#!/usr/bin/env python3
"""Phase 4.7a analysis: Experiment H TSCH re-run on the fixed firmware (H47:
Orchestra RPL non-storing rule with contiki-ng/contiki-ng PR #3355, PQ-Frag
feedback-path failure handling) versus the Phase 4.6 TSCH results.

Reads logs/runs/H47 and the Phase 4.6 CSVs (experiments/results/H_nodes.csv,
H_runs.csv, read-only). Writes only to experiments/results/phase4_7a/:

  H47_nodes.csv, H47_runs.csv          per-node / per-run results (fixed firmware)
  summary_H47_tsch.csv                 per-system summary (as summary_H.csv)
  summary_H47_tsch_tests.csv           (d) + admission vs (a), (c), (d), Holm
  H47_vs_H46_tsch.csv                  old vs new per system and metric, Holm
  H47_orchestra_fallback.csv           frames sent through the common slotframe
"""
import os
import re
import sys
import tempfile

import numpy as np
import pandas as pd
from scipy import stats

sys.path.insert(0, os.path.dirname(__file__))
import analyze_phase45 as p45  # noqa: E402
import analyze_phase46 as p46  # noqa: E402
import analyze_results as ar  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "experiments", "results", "phase4_7a")
OLD = os.path.join(ROOT, "experiments", "results")
METRICS = ("hsr", "pdr_storm", "pdr_cool", "psw_rate", "tsch_leave_storm", "e_per_node_net_mj")
KV = re.compile(r"(\w+)=(\S+)")


def summarize(N, R, outdir):
    """Runs analyze_phase46.exp_h with its output redirected to outdir."""
    old = p46.RES
    p46.RES = outdir
    try:
        S, T = p46.exp_h(N, R)
    finally:
        p46.RES = old
    return S, T


def fallback_counts():
    rows = []
    base = os.path.join(ROOT, "logs", "runs", "H47")
    for name in sorted(os.listdir(base)):
        f = os.path.join(base, name, "COOJA.testlog")
        if not os.path.exists(f):
            continue
        last = {}
        by_tag = {}
        for line in open(f, errors="replace"):
            if "PQCW_ORC" not in line:
                continue
            d = dict(KV.findall(line.split(":", 2)[2]))
            by_tag.setdefault(d["tag"], {})[int(d["id"])] = int(d["fallback"])
            last[int(d["id"])] = int(d["fallback"])
        row = dict(run=name, total=sum(last.values()), nodes_with_fallback=sum(
            1 for v in last.values() if v > 0))
        for tag in ("w", "s", "x", "z"):
            row[f"cum_{tag}"] = sum(by_tag.get(tag, {}).values()) if tag in by_tag else np.nan
        rows.append(row)
    return pd.DataFrame(rows)


def main():
    os.makedirs(OUT, exist_ok=True)
    # New results (fixed firmware); parse_mesh writes H47_nodes.csv / H47_runs.csv.
    old_res = p45.RES
    p45.RES = OUT
    try:
        N, R = p45.parse_mesh("H47")
    finally:
        p45.RES = old_res
    S, T = summarize(N, R, OUT)
    os.replace(os.path.join(OUT, "summary_H.csv"), os.path.join(OUT, "summary_H47_tsch.csv"))
    if os.path.exists(os.path.join(OUT, "summary_H_tests.csv")):
        os.replace(os.path.join(OUT, "summary_H_tests.csv"),
                   os.path.join(OUT, "summary_H47_tsch_tests.csv"))

    # Phase 4.6 TSCH results, recomputed from the committed CSVs (not modified).
    N0 = pd.read_csv(os.path.join(OLD, "H_nodes.csv"))
    R0 = pd.read_csv(os.path.join(OLD, "H_runs.csv"))
    N0, R0 = N0[N0.mac == "tsch"], R0[R0.mac == "tsch"]
    with tempfile.TemporaryDirectory() as tmp:
        S0, _ = summarize(N0, R0, tmp)

    R = R.copy()
    R0 = R0.copy()
    for X in (R, R0):
        X["psw_rate"] = X.psw_storm / X.storm_s * 100 / 20
    rows = []
    for s in sorted(R.system.unique()):
        for m in METRICS:
            x, y = R[R.system == s][m], R0[R0.system == s][m]
            u = stats.mannwhitneyu(x, y, alternative="two-sided")
            rows.append(dict(system=s, metric=m, mean_h46=y.mean(), mean_h47=x.mean(),
                             diff=x.mean() - y.mean(), p=u.pvalue,
                             cliffs_delta=ar.cliffs_delta(x, y), n_h46=len(y), n_h47=len(x)))
    C = pd.DataFrame(rows)
    C["p_holm"] = p46.holm(C.p.values)
    C.to_csv(os.path.join(OUT, "H47_vs_H46_tsch.csv"), index=False, float_format="%.6g")
    S0.to_csv(os.path.join(OUT, "summary_H46_tsch_recomputed.csv"), index=False,
              float_format="%.6g")

    F = fallback_counts()
    F.to_csv(os.path.join(OUT, "H47_orchestra_fallback.csv"), index=False)

    cols = ["system", "runs", "hsr", "hsr_ci_lo", "hsr_ci_hi", "lat_med_ms", "lat_p95_ms",
            "pdr_warm", "pdr_storm", "pdr_cool", "psw_rate", "tsch_leave_storm", "storm_s",
            "e_per_node_net_mj"]
    pd.set_option("display.width", 250)
    print("Phase 4.6 TSCH (recomputed)\n", S0[cols].round(2).to_string())
    print("Phase 4.7a TSCH (fixed)\n", S[cols].round(2).to_string())
    print(C.round(4).to_string())
    print(T.round(4).to_string() if len(T) else "no tests")
    F["system"] = F.run.str.replace(r"^storm_|_tsch_s\d+$", "", regex=True)
    print(F.groupby("system")[["total", "nodes_with_fallback"]].mean().round(1))


if __name__ == "__main__":
    main()
