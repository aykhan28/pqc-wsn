#!/usr/bin/env python3
"""Phase 4.7b full matrix (experiment J3, seeds 1-10): ephemeral cells (eph) against
BURST 0 (b0) and BURST 8 (b8) on Orchestra TSCH, firmware of the commit recorded
in build/fw/J3_fw_commit.txt (all three modes built with the same probe and log
flags: PQCW_DIAG, PQCW_QPROBE, PQCW_UALOG).

chain: 3 / 5 hops x RX 1.00 / 0.85 x (c) kem_auth_pqfrag, (d) full_adaptive x mode.
storm: 20-node TSCH storm, (c) and (d) + admission x mode, 600 s recovery window.

Statistics, as in Phase 4.7a (analyze_phase47a_burst.py, analyze_phase47a_i2ext.py):
- HSR with Wilson 95 % CIs; chain: Fisher exact test; storm: Mann-Whitney U on the
  per-run HSR (with the other per-run network metrics);
- latency of successful handshakes: median and pooled p95 with seed-bootstrap
  95 % CIs; chain: Mann-Whitney U per handshake; storm: Mann-Whitney U on the
  per-seed medians;
- all handshakes, time to success with failures censored at the handshake deadline
  (900 s): Kaplan-Meier median with a seed-bootstrap 95 % CI, log-rank test, and
  the seed-level restricted mean time to success (RMST up to the deadline,
  session origin) with Mann-Whitney U; storm also with the scheduled-start origin;
- comparisons: eph vs b0 and eph vs b8 in the same cell; Holm-Bonferroni over all
  tests of a family (chain; storm network metrics; storm latency).

Per-seed tables (no tests): radio on time of the root and the relays, 6LoWPAN
buffer drops, time-source losses and the ephemeral-record end reasons, from the
per-run extraction of analyze_phase47b_smoke.py.

Usage: analyze_phase47b.py [chain] [storm]
Outputs (experiments/results/phase4_7b/, every row with fw_commit):
J3_runs.csv, J3_handshakes.csv, J3_chain_seed_runs.csv, J3_chain_seed_nodes.csv,
summary_J3_chain.csv, summary_J3_chain_tests.csv, J3_storm_seed_runs.csv,
J3_storm_seed_nodes.csv, J3_storm_runs.csv, J3_storm_handshake_times.csv,
summary_J3_storm.csv, summary_J3_storm_tests.csv, summary_J3_storm_latency_tests.csv,
J3_seed_metrics.csv.
"""
import os
import re
import sys
import tempfile

import numpy as np
import pandas as pd
from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
WHAT = [a for a in sys.argv[1:] if not a.startswith("-")] or ["chain", "storm"]
_ARGV, sys.argv = sys.argv, [sys.argv[0], "J3"]   # the smoke module reads EXP from argv
import analyze_phase47b_smoke as sm  # noqa: E402
sys.argv = _ARGV
import analyze_phase45 as p45  # noqa: E402
import analyze_phase47a_i2ext as i2x  # noqa: E402
import analyze_phase47a_iso as iso  # noqa: E402
import analyze_results as ar  # noqa: E402
import run_experiments as rx  # noqa: E402

ROOT = sm.ROOT
OUT = sm.OUT
RUNS = sm.RUNS
EXP = "J3"
DEADLINE_MS = 900_000.0      # HS_DEADLINE_S of the TSCH firmware (chain and mesh)
MODES = ("b0", "b8", "eph")
PAIRS = (("eph", "b0"), ("eph", "b8"))
REL = ("ok", "idle", "max", "path", "leave", "newer", "fail", "last", "pidle", "noack")
SEED_COLS = (["radio_on_root_ms", "radio_on_root_pct", "radio_on_relay_mean_ms",
              "radio_on_relay_mean_pct", "lowpan_drop_root", "lowpan_drop_relays",
              "lowpan_drop_all", "ts_loss", "sync_age_max_s"]
             + [f"eph_rel_{k}" for k in REL] + ["eph_freed", "leak", "checks_failed"])


def fw_commit():
    with open(os.path.join(rx.FW_DIR, rx.J3_COMMIT_FILE)) as f:
        return f.read().strip()


COMMIT = fw_commit()


def write(df, name):
    df = df.copy()
    if "fw_commit" in df:
        df = df.drop(columns="fw_commit")
    df.insert(0, "fw_commit", COMMIT)
    os.makedirs(OUT, exist_ok=True)
    df.to_csv(os.path.join(OUT, name), index=False, float_format="%.6g")
    print("wrote", os.path.relpath(os.path.join(OUT, name), ROOT), len(df))


def km_block(d, tcol, prefix):
    med = i2x.km_median(d[tcol].values, d.success.values)
    lo, hi = i2x.km_median_ci(d, tcol, "success")
    return {f"{prefix}": med, f"{prefix}_ci_lo": lo, f"{prefix}_ci_hi": hi}


def lat_block(ok):
    q, qlo, qhi = iso.p95_seed_ci(ok)
    if ok.seed.nunique() > 1:
        mlo, mhi = i2x.median_seed_ci(ok)
    else:
        mlo = mhi = np.nan
    return dict(lat_med_ms=ok.lat_ms.median() if len(ok) else np.nan, lat_med_ci_lo=mlo,
                lat_med_ci_hi=mhi, lat_p95_ms=q, lat_p95_ci_lo=qlo, lat_p95_ci_hi=qhi)


def censored(d, tcol):
    return stats.CensoredData(uncensored=d[d.success == 1][tcol].values,
                              right=d[d.success == 0][tcol].values)


def logrank(d1, d0, tcol):
    if d1.success.sum() + d0.success.sum() == 0:
        return np.nan
    return stats.logrank(censored(d1, tcol), censored(d0, tcol)).pvalue


def mwu(x, y):
    x, y = pd.Series(x).dropna(), pd.Series(y).dropna()
    if len(x) < 2 or len(y) < 2:
        return np.nan, np.nan
    if x.nunique() == 1 and y.nunique() == 1 and x.iloc[0] == y.iloc[0]:
        return 1.0, 0.0
    return (stats.mannwhitneyu(x, y, alternative="two-sided").pvalue,
            ar.cliffs_delta(x.values, y.values))


def holm_col(T):
    T = T.copy()
    T["p_holm"] = np.nan
    m = T.p.notna()
    T.loc[m, "p_holm"] = ar.holm(T.loc[m, "p"].values)
    return T


# --------------------------------------------------------------------------
# Chain
# --------------------------------------------------------------------------
def chain():
    rows, nrows = sm.chain()               # parses J3 (chain rows) into OUT
    for f in ("J3_runs.csv", "J3_handshakes.csv"):
        write(pd.read_csv(os.path.join(OUT, f)), f)
    S = pd.DataFrame(rows)
    write(S, "J3_chain_seed_runs.csv")
    write(pd.DataFrame(nrows), "J3_chain_seed_nodes.csv")
    old = ar.RES
    ar.RES = OUT
    try:
        A = ar.load(EXP)
    finally:
        ar.RES = old
    A["mode"] = A.scen
    nodes = A.hops + 1
    A["duty_pct"] = 100 * (pd.to_numeric(A.e_tx_us_raw, errors="coerce")
                           + pd.to_numeric(A.e_listen_us_raw, errors="coerce")) \
        / (nodes * A.dur_ms * 1000)
    A["t_session_ms"] = np.where(A.success == 1, A.lat_ms, DEADLINE_MS)
    keys = ["system", "hops", "prr", "mode"]
    summ = []
    for k, g in A.groupby(keys):
        ok = g[g.success == 1]
        lo, hi = ar.wilson(len(ok), len(g))
        row = dict(zip(keys, k), runs=g.name.nunique(), n=len(g), ok=len(ok),
                   hsr=100 * len(ok) / len(g), hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi)
        row.update(lat_block(ok))
        row.update(km_block(g, "t_session_ms", "km_med_session_ms"))
        row.update(rmst_session_ms=g.groupby("seed").t_session_ms.mean().mean(),
                   e_total_mj=ok.e_total_mj.mean(), duty_pct=ok.duty_pct.mean(),
                   frames_tx=ok.frames_tx_net.mean())
        sr = S[(S.system == k[0]) & (S.topology == f"chain{k[1]}") & (S.prr == k[2])
               & (S["mode"] == k[3])]
        for c in ("radio_on_root_ms", "radio_on_relay_mean_ms", "lowpan_drop_root",
                  "lowpan_drop_relays", "ts_loss"):
            row[c + "_mean"] = sr[c].mean()
        summ.append(row)
    Sm = pd.DataFrame(summ)
    write(Sm, "summary_J3_chain.csv")
    tests = []
    for k, g in A.groupby(keys[:3]):
        for m1, m0 in PAIRS:
            g1, g0 = g[g["mode"] == m1], g[g["mode"] == m0]
            base = dict(zip(keys[:3], k), mode=m1, vs=m0)
            tab = [[int(g1.success.sum()), int((g1.success == 0).sum())],
                   [int(g0.success.sum()), int((g0.success == 0).sum())]]
            tests.append(dict(base, metric="hsr", value_1=100 * g1.success.mean(),
                              value_0=100 * g0.success.mean(), p=stats.fisher_exact(tab)[1],
                              cliffs_delta=np.nan))
            for m in ("lat_ms", "e_total_mj", "duty_pct"):
                x, y = g1[g1.success == 1][m], g0[g0.success == 1][m]
                p, cd = mwu(x, y)
                tests.append(dict(base, metric=m, value_1=x.median(), value_0=y.median(),
                                  p=p, cliffs_delta=cd))
            tests.append(dict(base, metric="logrank_session",
                              value_1=i2x.km_median(g1.t_session_ms.values, g1.success.values),
                              value_0=i2x.km_median(g0.t_session_ms.values, g0.success.values),
                              p=logrank(g1, g0, "t_session_ms"), cliffs_delta=np.nan))
            r1 = g1.groupby("seed").t_session_ms.mean()
            r0 = g0.groupby("seed").t_session_ms.mean()
            p, cd = mwu(r1, r0)
            tests.append(dict(base, metric="rmst_session_seed", value_1=r1.mean(),
                              value_0=r0.mean(), p=p, cliffs_delta=cd))
    T = holm_col(pd.DataFrame(tests))
    write(T, "summary_J3_chain_tests.csv")
    return Sm, T, S


# --------------------------------------------------------------------------
# Storm
# --------------------------------------------------------------------------
def start_times(run):
    sched, start = {}, {}
    for t, nid, p, kv in i2x.lines(os.path.join(RUNS, run, "COOJA.testlog"),
                                   ("PQCW_ADM", "PQCW_START")):
        if p == "PQCW_ADM" and kv.get("what") != "start":
            continue
        if p == "PQCW_START" and kv.get("seq") != "0":
            continue
        sched.setdefault(nid, t / 1000.0)
        if p == "PQCW_START":
            start.setdefault(nid, t / 1000.0)
    return sched, start


def storm_mesh():
    names = sorted(x for x in os.listdir(RUNS) if x.startswith("storm_")
                   and os.path.exists(os.path.join(RUNS, x, "result.txt")))
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, EXP))
        for x in names:
            os.symlink(os.path.join(RUNS, x), os.path.join(tmp, EXP, x))
        old = p45.RUNS
        p45.RUNS = tmp
        try:
            N, R = iso.parse_mesh(EXP)
        finally:
            p45.RUNS = old
    for X in (N, R):
        X["mode"] = X.run.map(sm.mode_of)
    return N, R


def storm():
    rows, nrows = sm.storm()
    S = pd.DataFrame(rows)
    write(S, "J3_storm_seed_runs.csv")
    write(pd.DataFrame(nrows), "J3_storm_seed_nodes.csv")
    N, R = storm_mesh()
    write(R, "J3_storm_runs.csv")
    hs = []
    for run, g in N.groupby("run"):
        sched, start = start_times(run)
        for _, r in g.iterrows():
            n = int(r.node)
            t0 = start.get(n)
            ts = sched.get(n, t0)
            defer = (t0 - ts) if t0 is not None and ts is not None else np.nan
            ok = int(r.success)
            hs.append(dict(run=run, system=r.system, mode=r["mode"], seed=int(r.seed), node=n,
                           depth=r.depth, success=ok, lat_ms=r.lat_ms, defer_ms=defer,
                           t_session_ms=r.lat_ms if ok else DEADLINE_MS,
                           t_sched_ms=(defer + (r.lat_ms if ok else DEADLINE_MS))))
    H = pd.DataFrame(hs)
    write(H, "J3_storm_handshake_times.csv")
    net = ("hsr", "pdr_storm", "pdr_cool", "psw_rate", "tsch_leave_storm",
           "tsch_leave_cool", "e_per_node_net_mj")
    summ = []
    for (s, m), g in R.groupby(["system", "mode"]):
        d = H[(H.system == s) & (H["mode"] == m)]
        ok = d[d.success == 1]
        lo, hi = ar.wilson(len(ok), len(d))
        row = dict(system=s, mode=m, runs=len(g), handshakes=len(d), successes=len(ok),
                   hsr_pooled=100 * len(ok) / len(d), hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi)
        row.update(lat_block(ok))
        for o in ("session", "sched"):
            row.update(km_block(d.dropna(subset=[f"t_{o}_ms"]), f"t_{o}_ms",
                                f"km_med_{o}_ms"))
        row["rmst_session_ms"] = d.groupby("seed").t_session_ms.mean().mean()
        row["defer_mean_ms"] = d.defer_ms.mean()
        for c in net:
            row[c + "_mean"] = g[c].mean()
        for c in ("pdr_storm", "pdr_cool", "e_per_node_net_mj"):
            row[c + "_ci_lo"], row[c + "_ci_hi"] = ar.boot_ci(g[c].values)
        sr = S[(S.system == s) & (S["mode"] == m)]
        for c in ("radio_on_root_ms", "radio_on_relay_mean_ms", "lowpan_drop_root",
                  "lowpan_drop_relays", "lowpan_drop_all", "ts_loss"):
            row[c + "_mean"] = sr[c].mean()
        summ.append(row)
    Sm = pd.DataFrame(summ)
    write(Sm, "summary_J3_storm.csv")
    tests, ltests = [], []
    for s, g in R.groupby("system"):
        for m1, m0 in PAIRS:
            base = dict(system=s, mode=m1, vs=m0)
            for c in net:
                x, y = g[g["mode"] == m1][c], g[g["mode"] == m0][c]
                p, cd = mwu(x, y)
                tests.append(dict(base, metric=c, mean_1=x.mean(), mean_0=y.mean(), p=p,
                                  cliffs_delta=cd))
            d1 = H[(H.system == s) & (H["mode"] == m1)]
            d0 = H[(H.system == s) & (H["mode"] == m0)]
            a1 = d1[d1.success == 1].groupby("seed").lat_ms.median()
            a0 = d0[d0.success == 1].groupby("seed").lat_ms.median()
            p, cd = mwu(a1, a0)
            ltests.append(dict(base, test="mwu_seed_median_successful", stat_1=a1.median(),
                               stat_0=a0.median(), p=p, cliffs_delta=cd))
            r1 = d1.groupby("seed").t_session_ms.mean()
            r0 = d0.groupby("seed").t_session_ms.mean()
            p, cd = mwu(r1, r0)
            ltests.append(dict(base, test="mwu_seed_rmst_session", stat_1=r1.mean(),
                               stat_0=r0.mean(), p=p, cliffs_delta=cd))
            for o in ("session", "sched"):
                tcol = f"t_{o}_ms"
                e1, e0 = d1.dropna(subset=[tcol]), d0.dropna(subset=[tcol])
                ltests.append(dict(base, test=f"logrank_{o}",
                                   stat_1=i2x.km_median(e1[tcol].values, e1.success.values),
                                   stat_0=i2x.km_median(e0[tcol].values, e0.success.values),
                                   p=logrank(e1, e0, tcol), cliffs_delta=np.nan))
    T = holm_col(pd.DataFrame(tests))
    LT = holm_col(pd.DataFrame(ltests))
    write(T, "summary_J3_storm_tests.csv")
    write(LT, "summary_J3_storm_latency_tests.csv")
    return Sm, T, LT, S


def seed_metrics(parts):
    D = pd.concat(parts, ignore_index=True)
    cols = ["topology", "prr", "system", "mode", "seed", "run", "hsr_pct"] + \
        [c for c in SEED_COLS if c in D]
    D = D[cols].sort_values(["topology", "prr", "system", "mode", "seed"],
                            ascending=[True, False, True, True, True])
    write(D, "J3_seed_metrics.csv")
    return D


def main():
    pd.set_option("display.width", 250)
    pd.set_option("display.max_columns", 60)
    parts = []
    if "chain" in WHAT:
        Sm, T, S = chain()
        parts.append(S)
        print(Sm.round(2).to_string())
        print(T.round(4).to_string())
    if "storm" in WHAT:
        Sm, T, LT, S = storm()
        parts.append(S)
        print(Sm.round(2).to_string())
        print(T.round(4).to_string())
        print(LT.round(4).to_string())
    if parts:
        seed_metrics(parts)


if __name__ == "__main__":
    main()
