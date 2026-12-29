#!/usr/bin/env python3
"""Phase 4.8a, Step 1: BURST 8 vs. BURST 0 (b8-b0) on the existing J3 tables
(experiment J3, firmware a3de7ab, 240 chain + 60 storm runs). No new runs; reads
only experiments/results/phase4_7b/J3_*.csv and writes
experiments/results/phase4_8/J3_b8_vs_b0_tests.csv.

Methods as in Phase 4.7b (analyze_phase47b.py): HSR with Wilson 95 % CIs, chain
Fisher exact test, storm Mann-Whitney U on per-run values; latency of successful
handshakes with seed-bootstrap 95 % CIs of the median; time to success with
failures censored at the 900 s deadline (Kaplan-Meier median with seed-bootstrap
CI, log-rank test, seed-level RMST with Mann-Whitney U).

Holm-Bonferroni in three b8-b0 families of their own (chain, storm network,
storm latency); the eph-b0 / eph-b8 families of summary_J3_*_tests.csv are not
recomputed or changed.
"""
import os
import sys

import numpy as np
import pandas as pd
from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
_ARGV, sys.argv = sys.argv, [sys.argv[0]]
import analyze_phase47b as j3  # noqa: E402
sys.argv = _ARGV
import analyze_phase47a_i2ext as i2x  # noqa: E402
import analyze_results as ar  # noqa: E402

ROOT = j3.ROOT
SRC = os.path.join(ROOT, "experiments", "results", "phase4_7b")
OUT = os.path.join(ROOT, "experiments", "results", "phase4_8")
M1, M0 = "b8", "b0"
DEADLINE_MS = j3.DEADLINE_MS


def wilson_pct(k, n):
    lo, hi = ar.wilson(int(k), int(n))
    return 100 * lo, 100 * hi


def med_ci(ok):
    if ok.seed.nunique() < 2:
        return np.nan, np.nan
    return i2x.median_seed_ci(ok)


def chain_family():
    old = ar.RES
    ar.RES = SRC
    try:
        A = ar.load("J3")
    finally:
        ar.RES = old
    A["mode"] = A.scen
    A["duty_pct"] = 100 * (pd.to_numeric(A.e_tx_us_raw, errors="coerce")
                           + pd.to_numeric(A.e_listen_us_raw, errors="coerce")) \
        / ((A.hops + 1) * A.dur_ms * 1000)
    A["t_session_ms"] = np.where(A.success == 1, A.lat_ms, DEADLINE_MS)
    rows = []
    for (s, h, prr), g in A.groupby(["system", "hops", "prr"]):
        g1, g0 = g[g["mode"] == M1], g[g["mode"] == M0]
        base = dict(family="chain", topology=f"chain{h}", system=s, hops=h, prr=prr,
                    mode=M1, vs=M0, n_1=len(g1), n_0=len(g0))
        k1, k0 = int(g1.success.sum()), int(g0.success.sum())
        l1, h1 = wilson_pct(k1, len(g1))
        l0, h0 = wilson_pct(k0, len(g0))
        tab = [[k1, len(g1) - k1], [k0, len(g0) - k0]]
        rows.append(dict(base, metric="hsr", test="fisher", value_1=100 * k1 / len(g1),
                         ci_lo_1=l1, ci_hi_1=h1, value_0=100 * k0 / len(g0), ci_lo_0=l0,
                         ci_hi_0=h0, p=stats.fisher_exact(tab)[1], cliffs_delta=np.nan))
        ok1, ok0 = g1[g1.success == 1], g0[g0.success == 1]
        for m in ("lat_ms", "e_total_mj", "duty_pct"):
            p, cd = j3.mwu(ok1[m], ok0[m])
            r = dict(base, metric=m, test="mwu", value_1=ok1[m].median(),
                     value_0=ok0[m].median(), p=p, cliffs_delta=cd)
            if m == "lat_ms":
                r["ci_lo_1"], r["ci_hi_1"] = med_ci(ok1)
                r["ci_lo_0"], r["ci_hi_0"] = med_ci(ok0)
            rows.append(r)
        km1 = j3.km_block(g1, "t_session_ms", "k")
        km0 = j3.km_block(g0, "t_session_ms", "k")
        rows.append(dict(base, metric="km_median_session_ms", test="logrank",
                         value_1=km1["k"], ci_lo_1=km1["k_ci_lo"], ci_hi_1=km1["k_ci_hi"],
                         value_0=km0["k"], ci_lo_0=km0["k_ci_lo"], ci_hi_0=km0["k_ci_hi"],
                         p=j3.logrank(g1, g0, "t_session_ms"), cliffs_delta=np.nan))
        r1 = g1.groupby("seed").t_session_ms.mean()
        r0 = g0.groupby("seed").t_session_ms.mean()
        p, cd = j3.mwu(r1, r0)
        rows.append(dict(base, metric="rmst_session_ms", test="mwu_seed", value_1=r1.mean(),
                         value_0=r0.mean(), p=p, cliffs_delta=cd))
    return pd.DataFrame(rows)


def storm_families():
    R = pd.read_csv(os.path.join(SRC, "J3_storm_runs.csv"))
    H = pd.read_csv(os.path.join(SRC, "J3_storm_handshake_times.csv"))
    net = ("hsr", "pdr_storm", "pdr_cool", "psw_rate", "tsch_leave_storm",
           "tsch_leave_cool", "e_per_node_net_mj")
    rows, lrows = [], []
    for s, g in R.groupby("system"):
        x1, x0 = g[g["mode"] == M1], g[g["mode"] == M0]
        d1 = H[(H.system == s) & (H["mode"] == M1)]
        d0 = H[(H.system == s) & (H["mode"] == M0)]
        base = dict(topology="storm20", system=s, mode=M1, vs=M0)
        for c in net:
            p, cd = j3.mwu(x1[c], x0[c])
            r = dict(base, family="storm_net", metric=c, test="mwu_run", n_1=len(x1),
                     n_0=len(x0), value_1=x1[c].mean(), value_0=x0[c].mean(), p=p,
                     cliffs_delta=cd)
            if c == "hsr":   # pooled handshake HSR with Wilson CIs (descriptive)
                k1, k0 = int(d1.success.sum()), int(d0.success.sum())
                r["ci_lo_1"], r["ci_hi_1"] = wilson_pct(k1, len(d1))
                r["ci_lo_0"], r["ci_hi_0"] = wilson_pct(k0, len(d0))
            else:
                r["ci_lo_1"], r["ci_hi_1"] = ar.boot_ci(x1[c].values)
                r["ci_lo_0"], r["ci_hi_0"] = ar.boot_ci(x0[c].values)
            rows.append(r)
        lb = dict(base, family="storm_latency", n_1=len(d1), n_0=len(d0))
        a1 = d1[d1.success == 1].groupby("seed").lat_ms.median()
        a0 = d0[d0.success == 1].groupby("seed").lat_ms.median()
        p, cd = j3.mwu(a1, a0)
        c1, c0 = med_ci(d1[d1.success == 1]), med_ci(d0[d0.success == 1])
        lrows.append(dict(lb, metric="lat_med_successful_ms", test="mwu_seed_median",
                          value_1=d1[d1.success == 1].lat_ms.median(), ci_lo_1=c1[0],
                          ci_hi_1=c1[1], value_0=d0[d0.success == 1].lat_ms.median(),
                          ci_lo_0=c0[0], ci_hi_0=c0[1], p=p, cliffs_delta=cd))
        r1 = d1.groupby("seed").t_session_ms.mean()
        r0 = d0.groupby("seed").t_session_ms.mean()
        p, cd = j3.mwu(r1, r0)
        lrows.append(dict(lb, metric="rmst_session_ms", test="mwu_seed", value_1=r1.mean(),
                          value_0=r0.mean(), p=p, cliffs_delta=cd))
        for o in ("session", "sched"):
            t = f"t_{o}_ms"
            e1, e0 = d1.dropna(subset=[t]), d0.dropna(subset=[t])
            k1, k0 = j3.km_block(e1, t, "k"), j3.km_block(e0, t, "k")
            lrows.append(dict(lb, metric=f"km_median_{o}_ms", test="logrank",
                              value_1=k1["k"], ci_lo_1=k1["k_ci_lo"], ci_hi_1=k1["k_ci_hi"],
                              value_0=k0["k"], ci_lo_0=k0["k_ci_lo"], ci_hi_0=k0["k_ci_hi"],
                              p=j3.logrank(e1, e0, t), cliffs_delta=np.nan))
    return pd.DataFrame(rows), pd.DataFrame(lrows)


def main():
    C = j3.holm_col(chain_family())
    S, L = storm_families()
    S, L = j3.holm_col(S), j3.holm_col(L)
    T = pd.concat([C, S, L], ignore_index=True)
    cols = ["family", "topology", "system", "hops", "prr", "mode", "vs", "metric", "test",
            "n_1", "n_0", "value_1", "ci_lo_1", "ci_hi_1", "value_0", "ci_lo_0", "ci_hi_0",
            "p", "p_holm", "cliffs_delta"]
    T = T[cols]
    T.insert(0, "fw_commit", j3.COMMIT)
    os.makedirs(OUT, exist_ok=True)
    T.to_csv(os.path.join(OUT, "J3_b8_vs_b0_tests.csv"), index=False, float_format="%.6g")
    print("wrote experiments/results/phase4_8/J3_b8_vs_b0_tests.csv", len(T),
          T.groupby("family").size().to_dict())


if __name__ == "__main__":
    main()
