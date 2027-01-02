#!/usr/bin/env python3
"""Phase 4.8b K1 statistical analysis (4.7a / 4.7b / 4.8a methodology).

Reads:
  experiments/results/phase4_8/K1_chain_runs.csv        (480 rows)
  experiments/results/phase4_8/K1_storm_runs.csv        (40 rows)
  experiments/results/phase4_8/K1_storm_handshakes.csv  (760 rows)

Pre-specified contrasts (s1 vs s0):
  1. hybrid          vs classical
  2. hybrid          vs kem_auth_pqfrag  ((c))
  3. classical       vs baseline_sig     ((a))
  4. kem_auth_pqfrag vs baseline_sig     ((c) vs (a))

Pre-specified Holm-Bonferroni families:
  - chain_csma    : 3 hops x 2 PRR x 4 contrasts x 5 valid metrics = 120 valid tests
                    (hsr Fisher, lat_ms MWU, e_total_net_mj MWU,
                     km_median_session_ms log-rank @ 300 s, rmst_session_ms MWU @ 300 s).
                    The 24 e_total_with_listen_net_mj tests are marked valid=False and
                    excluded from chain_csma Holm because Contiki-NG CSMA keeps the radio
                    permanently on (e_listen_net_mj == 0 after background subtraction in
                    all 240/240 CSMA runs) and E_tot+L omits e_radio_rx_mj. The original
                    144-test Holm values are preserved in column p_holm_all144.
  - chain_tsch_b0 : 3 hops x 2 PRR x 4 contrasts x 6 valid metrics = 144 valid tests
                    (same 5 metrics plus valid e_total_with_listen_net_mj, censored @ 900 s;
                     p_holm == p_holm_all144).
  - storm_net     : 4 contrasts x 8 per-run metrics = 32 tests
                    (hsr, pdr_storm, pdr_cool, psw_rate, tsch_leave_storm,
                     tsch_leave_cool, e_per_node_net_mj,
                     e_per_node_with_listen_net_mj)
  - storm_latency : 4 contrasts x 3 latency/survival metrics = 12 tests
                    - rmst_session_ms (mwu_seed @ 900 s): PRIMARY latency measure
                      (seed-level, matching Phase 4.7a Section 15.4.1).
                    - lat_med_successful_ms (mwu_seed_median): SECONDARY (conditional
                      on successful handshakes only; selection-biased when HSR < 100%).
                    - km_median_session_ms (logrank @ 900 s): SUPPORTIVE ONLY (handshake-
                      level log-rank ignores within-seed dependence across the 19
                      handshakes per run).

Writes (all under experiments/results/phase4_8/, every row with fw_commit):
  - summary_K1_chain.csv
  - summary_K1_chain_tests.csv
  - summary_K1_storm.csv
  - summary_K1_storm_tests.csv
"""
import collections
import math
import os
import sys

import numpy as np
import pandas as pd
from scipy import stats

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_experiments as rx  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "experiments", "results", "phase4_8")
RUNS_DIR = os.path.join(ROOT, "logs", "runs", "K1")

P_TX_MW, P_RX_MW, P_CPU_MW = 14.4, 13.8, 10.0
F_CPU = 64e6
PHY_OVERHEAD = 8
US_PER_BYTE = 32.0

CONTRASTS = [
    ("hybrid", "classical"),
    ("hybrid", "kem_auth_pqfrag"),
    ("classical", "baseline_sig"),
    ("kem_auth_pqfrag", "baseline_sig"),
]
SYSTEM_ORDER = ["classical", "hybrid", "kem_auth_pqfrag", "baseline_sig"]
DEADLINE_MS = {"csma": 300_000.0, "tsch": 900_000.0}
N_BOOT = 10000
RNG = np.random.default_rng(20270102)


def wilson_pct(k, n, z=1.959964):
    if n == 0:
        return np.nan, np.nan
    p = k / n
    d = 1.0 + z * z / n
    c = (p + z * z / (2.0 * n)) / d
    h = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / d
    return 100.0 * max(0.0, c - h), 100.0 * min(1.0, c + h)


def boot_ci_1d(arr, fn=np.mean):
    x = np.asarray(arr, float)
    x = x[~np.isnan(x)]
    if len(x) < 2:
        return np.nan, np.nan
    idx = RNG.integers(0, len(x), (N_BOOT, len(x)))
    vals = np.apply_along_axis(fn, 1, x[idx])
    return float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))


def seed_boot_ci(df, col, fn):
    seeds = sorted(df["seed"].unique())
    if len(seeds) < 2:
        return np.nan, np.nan
    groups = [df[df["seed"] == s][col].dropna().values for s in seeds]
    out = []
    for _ in range(N_BOOT):
        pick = RNG.integers(0, len(groups), len(groups))
        sample = np.concatenate([groups[i] for i in pick])
        if len(sample) > 0:
            out.append(fn(sample))
    if len(out) < 2:
        return np.nan, np.nan
    return float(np.percentile(out, 2.5)), float(np.percentile(out, 97.5))


def mwu(a, b):
    x = pd.Series(a, dtype=float).dropna().values
    y = pd.Series(b, dtype=float).dropna().values
    if len(x) == 0 or len(y) == 0:
        return np.nan, np.nan
    if np.all(x == x[0]) and np.all(y == y[0]) and x[0] == y[0]:
        return 1.0, 0.0
    res = stats.mannwhitneyu(x, y, alternative="two-sided")
    # Cliff's delta = 2*U / (nx*ny) - 1
    cd = 2.0 * res.statistic / (len(x) * len(y)) - 1.0
    return float(res.pvalue), float(cd)


def km_median(times, events):
    t = np.asarray(times, float)
    e = np.asarray(events, int)
    if len(t) == 0:
        return np.nan
    order = np.argsort(t)
    t, e = t[order], e[order]
    s = 1.0
    n = len(t)
    i = 0
    while i < n:
        cur = t[i]
        d = 0
        c = 0
        while i < n and t[i] == cur:
            if e[i] == 1:
                d += 1
            else:
                c += 1
            i += 1
        at_risk = n - (i - d - c)
        if d > 0 and at_risk > 0:
            s *= (1.0 - d / at_risk)
            if s <= 0.5:
                return float(cur)
    return float("inf")


def km_median_with_ci(df, tcol="t_session_ms"):
    med = km_median(df[tcol].values, df["success"].values)
    seeds = sorted(df["seed"].unique())
    if len(seeds) < 2:
        return med, np.nan, np.nan
    groups = [(df[df["seed"] == s][tcol].values, df[df["seed"] == s]["success"].values) for s in seeds]
    boots = []
    for _ in range(N_BOOT):
        pick = RNG.integers(0, len(groups), len(groups))
        ts = np.concatenate([groups[i][0] for i in pick])
        es = np.concatenate([groups[i][1] for i in pick])
        boots.append(km_median(ts, es))
    boots = np.asarray(boots, float)
    return med, float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))


def logrank(df1, df0, tcol="t_session_ms"):
    t1, e1 = df1[tcol].values.astype(float), df1["success"].values.astype(int)
    t0, e0 = df0[tcol].values.astype(float), df0["success"].values.astype(int)
    ev_times = np.unique(np.concatenate([t1[e1 == 1], t0[e0 == 1]]))
    if len(ev_times) == 0:
        return 1.0
    o1 = e1_exp = var = 0.0
    for tm in ev_times:
        n1 = int(np.sum(t1 >= tm))
        n0 = int(np.sum(t0 >= tm))
        n = n1 + n0
        if n <= 1:
            continue
        d1 = int(np.sum((t1 == tm) & (e1 == 1)))
        d0 = int(np.sum((t0 == tm) & (e0 == 1)))
        d = d1 + d0
        o1 += d1
        e1_exp += n1 * d / n
        var += n1 * n0 * d * (n - d) / (n * n * (n - 1))
    if var <= 0.0:
        return 1.0
    z2 = (o1 - e1_exp) ** 2 / var
    return float(stats.chi2.sf(z2, 1))


def holm_adjust(df, out_col="p_holm", mask=None, p_col="p"):
    df = df.copy()
    p = df[p_col].values.astype(float)
    valid = ~np.isnan(p)
    if mask is not None:
        valid = valid & np.asarray(mask, dtype=bool)
    adj = np.full(len(p), np.nan)
    idx = np.where(valid)[0]
    m = len(idx)
    if m > 0:
        order = idx[np.argsort(p[idx])]
        running = 0.0
        for rank, i in enumerate(order):
            val = min(1.0, (m - rank) * p[i])
            running = max(running, val)
            adj[i] = running
    df[out_col] = adj
    return df


def compute_tsch_unclamped(C, R, fw_commit):
    """Audit per-node max(0.0, delta - bg) clamping in K1 TSCH runs and compute unclamped energies."""
    C = C.copy()
    R = R.copy()
    audit_rows = []
    unclamped_run_rows = []

    # --- TSCH chain (240 runs) ---
    c_node_negs = collections.defaultdict(list)
    c_run_clamped = collections.defaultdict(set)
    c_run_diffs = collections.defaultdict(list)
    c_node_totals = collections.defaultdict(int)

    u_tot_c, u_tot_l_c = [], []
    for _, row in C.iterrows():
        if row["mac"] != "tsch":
            u_tot_c.append(row["e_total_net_mj"])
            u_tot_l_c.append(row["e_total_with_listen_net_mj"])
            continue
        run = row["run"]
        sys_name = row["system"]
        hops = int(row["hops"])
        nodes = list(range(1, hops + 2))
        _, tm = rx.parse_log(os.path.join(RUNS_DIR, run, "COOJA.testlog"))

        u_tx = u_brx = u_frx = u_li = 0.0
        c_tx = c_brx = c_frx = c_li = 0.0
        for n in nodes:
            c_node_totals[sys_name] += 1
            tb, te = tm[(n, "b0")], tm[(n, "e0")]
            d = te["sim_us"] - tb["sim_us"]
            r0, r1 = tm[(n, "r")], tm[(n, "b0")]
            span = r1["sim_us"] - r0["sim_us"]

            def dval(f):
                return (te[f] - tb[f]) - (((r1[f] - r0[f]) / span) * d if span > 0 else 0.0)

            d_tx, d_brx, d_frx, d_li = dval("e_tx_us"), dval("bytes_rx"), dval("frames_rx"), dval("e_listen_us")
            if d_tx < 0:
                c_node_negs[(sys_name, "e_tx")].append(d_tx * P_TX_MW / 1e6)
                c_run_clamped[(sys_name, "e_tx")].add(run)
            if d_brx < 0 or d_frx < 0:
                clip_rx = (min(0.0, d_brx) + PHY_OVERHEAD * min(0.0, d_frx)) * US_PER_BYTE * P_RX_MW / 1e6
                c_node_negs[(sys_name, "e_rx")].append(clip_rx)
                c_run_clamped[(sys_name, "e_rx")].add(run)
            if d_li < 0:
                c_node_negs[(sys_name, "e_listen")].append(d_li * P_RX_MW / 1e6)
                c_run_clamped[(sys_name, "e_listen")].add(run)

            u_tx += d_tx; c_tx += max(0.0, d_tx)
            u_brx += d_brx; c_brx += max(0.0, d_brx)
            u_frx += d_frx; c_frx += max(0.0, d_frx)
            u_li += d_li; c_li += max(0.0, d_li)

        e_cr = float(row["crypto_cycles_total"]) / F_CPU * P_CPU_MW
        etx_u, etx_c = u_tx * P_TX_MW / 1e6, c_tx * P_TX_MW / 1e6
        erx_u = (u_brx + PHY_OVERHEAD * u_frx) * US_PER_BYTE * P_RX_MW / 1e6
        erx_c = (c_brx + PHY_OVERHEAD * c_frx) * US_PER_BYTE * P_RX_MW / 1e6
        eli_u, eli_c = u_li * P_RX_MW / 1e6, c_li * P_RX_MW / 1e6

        assert round(etx_c + erx_c + e_cr, 4) == float(row["e_total_net_mj"]), f"chain mismatch {run}"
        assert round(etx_c + eli_c + e_cr, 4) == float(row["e_total_with_listen_net_mj"]), f"chain listen mismatch {run}"

        if etx_u != etx_c:
            c_run_diffs[(sys_name, "e_tx")].append(etx_u - etx_c)
        if erx_u != erx_c:
            c_run_diffs[(sys_name, "e_rx")].append(erx_u - erx_c)
        if eli_u != eli_c:
            c_run_diffs[(sys_name, "e_listen")].append(eli_u - eli_c)

        et_u = round(etx_u + erx_u + e_cr, 4)
        etl_u = round(etx_u + eli_u + e_cr, 4)
        u_tot_c.append(et_u)
        u_tot_l_c.append(etl_u)
        unclamped_run_rows.append(dict(
            fw_commit=fw_commit, topology=f"chain{hops}_tsch_b0", run=run, system=sys_name,
            hops=hops, prr=row["prr"], seed=row["seed"],
            e_tx_clamped_mj=round(etx_c, 4), e_tx_unclamped_mj=round(etx_u, 4),
            e_rx_clamped_mj=round(erx_c, 4), e_rx_unclamped_mj=round(erx_u, 4),
            e_listen_clamped_mj=round(eli_c, 4), e_listen_unclamped_mj=round(eli_u, 4),
            e_total_clamped_mj=row["e_total_net_mj"], e_total_unclamped_mj=et_u,
            e_total_with_listen_clamped_mj=row["e_total_with_listen_net_mj"],
            e_total_with_listen_unclamped_mj=etl_u,
            e_per_node_clamped_mj="", e_per_node_unclamped_mj="",
            e_per_node_with_listen_clamped_mj="", e_per_node_with_listen_unclamped_mj="",
        ))

    C["e_total_unclamped_mj"] = u_tot_c
    C["e_total_with_listen_unclamped_mj"] = u_tot_l_c

    # --- TSCH storm (40 runs) ---
    s_node_negs = collections.defaultdict(list)
    s_run_clamped = collections.defaultdict(set)
    s_run_diffs = collections.defaultdict(list)
    s_node_totals = collections.defaultdict(int)

    u_rad_s, u_li_s, u_en_s, u_enl_s = [], [], [], []
    for _, row in R.iterrows():
        run = row["run"]
        sys_name = row["system"]
        tm = {}
        for line in open(os.path.join(RUNS_DIR, run, "COOJA.testlog"), errors="replace"):
            parts = line.rstrip("\n").split(":", 2)
            if len(parts) != 3 or not parts[2].startswith("PQCW_TM "):
                continue
            t_us, nid, msg = int(parts[0]), int(parts[1]), parts[2]
            kv = dict(rx.KV.findall(msg))
            tag = kv.get("tag")
            rec = {k: int(v) for k, v in kv.items() if k != "tag" and v.lstrip("-").isdigit()}
            rec["t"] = t_us
            tm[(nid, tag)] = rec

        u_tx = u_brx = u_frx = u_li = cyc = 0.0
        c_tx = c_brx = c_frx = c_li = 0.0
        for n in range(1, 21):
            if not all((n, t) in tm for t in ("w", "s", "x")):
                continue
            s_node_totals[sys_name] += 1
            w, s, x = tm[(n, "w")], tm[(n, "s")], tm[(n, "x")]
            dur, span = x["t"] - s["t"], s["t"] - w["t"]
            cyc += x.get("crypto_cycles", 0) - s.get("crypto_cycles", 0)

            def dval(f):
                return (x.get(f, 0) - s.get(f, 0)) - ((s.get(f, 0) - w.get(f, 0)) / span * dur if span > 0 else 0.0)

            d_tx, d_brx, d_frx, d_li = dval("e_tx_us"), dval("bytes_rx"), dval("frames_rx"), dval("e_listen_us")
            if d_tx < 0:
                s_node_negs[(sys_name, "e_tx")].append(d_tx * P_TX_MW / 1e6)
                s_run_clamped[(sys_name, "e_tx")].add(run)
            if d_brx < 0 or d_frx < 0:
                clip_rx = (min(0.0, d_brx) + PHY_OVERHEAD * min(0.0, d_frx)) * US_PER_BYTE * P_RX_MW / 1e6
                s_node_negs[(sys_name, "e_rx")].append(clip_rx)
                s_run_clamped[(sys_name, "e_rx")].add(run)
            if d_li < 0:
                s_node_negs[(sys_name, "e_listen")].append(d_li * P_RX_MW / 1e6)
                s_run_clamped[(sys_name, "e_listen")].add(run)

            u_tx += d_tx; c_tx += max(0.0, d_tx)
            u_brx += d_brx; c_brx += max(0.0, d_brx)
            u_frx += d_frx; c_frx += max(0.0, d_frx)
            u_li += d_li; c_li += max(0.0, d_li)

        e_cr = cyc / F_CPU * P_CPU_MW
        etx_u, etx_c = u_tx * P_TX_MW / 1e6, c_tx * P_TX_MW / 1e6
        erx_u = (u_brx + PHY_OVERHEAD * u_frx) * US_PER_BYTE * P_RX_MW / 1e6
        erx_c = (c_brx + PHY_OVERHEAD * c_frx) * US_PER_BYTE * P_RX_MW / 1e6
        eli_u, eli_c = u_li * P_RX_MW / 1e6, c_li * P_RX_MW / 1e6

        assert round((etx_c + erx_c + e_cr) / 20.0, 3) == float(row["e_per_node_net_mj"]), f"storm mismatch {run}"
        assert round((etx_c + eli_c + e_cr) / 20.0, 3) == float(row["e_per_node_with_listen_net_mj"]), f"storm listen mismatch {run}"

        if etx_u != etx_c:
            s_run_diffs[(sys_name, "e_tx")].append(etx_u - etx_c)
        if erx_u != erx_c:
            s_run_diffs[(sys_name, "e_rx")].append(erx_u - erx_c)
        if eli_u != eli_c:
            s_run_diffs[(sys_name, "e_listen")].append(eli_u - eli_c)

        et_u = etx_u + erx_u + e_cr
        etl_u = etx_u + eli_u + e_cr
        u_rad_s.append(round(etx_u + erx_u, 3))
        u_li_s.append(round(eli_u, 3))
        u_en_s.append(round(et_u / 20.0, 3))
        u_enl_s.append(round(etl_u / 20.0, 3))
        unclamped_run_rows.append(dict(
            fw_commit=fw_commit, topology="storm20_tsch_b8", run=run, system=sys_name,
            hops=0, prr=row["prr"], seed=row["seed"],
            e_tx_clamped_mj=round(etx_c, 3), e_tx_unclamped_mj=round(etx_u, 3),
            e_rx_clamped_mj=round(erx_c, 3), e_rx_unclamped_mj=round(erx_u, 3),
            e_listen_clamped_mj=round(eli_c, 3), e_listen_unclamped_mj=round(eli_u, 3),
            e_total_clamped_mj=row["e_total_net_mj"], e_total_unclamped_mj=round(et_u, 3),
            e_total_with_listen_clamped_mj=row["e_total_with_listen_net_mj"],
            e_total_with_listen_unclamped_mj=round(etl_u, 3),
            e_per_node_clamped_mj=row["e_per_node_net_mj"],
            e_per_node_unclamped_mj=round(et_u / 20.0, 3),
            e_per_node_with_listen_clamped_mj=row["e_per_node_with_listen_net_mj"],
            e_per_node_with_listen_unclamped_mj=round(etl_u / 20.0, 3),
        ))

    R["e_radio_unclamped_mj"] = u_rad_s
    R["e_listen_unclamped_mj"] = u_li_s
    R["e_per_node_unclamped_mj"] = u_en_s
    R["e_per_node_with_listen_unclamped_mj"] = u_enl_s

    for topo, n_runs, node_tots, r_clamp, n_negs, r_diffs in (
        ("chain_tsch_b0", 60, c_node_totals, c_run_clamped, c_node_negs, c_run_diffs),
        ("storm20_tsch_b8", 10, s_node_totals, s_run_clamped, s_node_negs, s_run_diffs),
    ):
        for s in SYSTEM_ORDER:
            for m in ("e_tx", "e_rx", "e_listen"):
                negs = np.asarray(n_negs[(s, m)], float)
                rds = np.asarray(r_diffs[(s, m)], float)
                audit_rows.append(dict(
                    fw_commit=fw_commit, topology=topo, system=s, metric=m,
                    runs_total=n_runs, runs_clamped=len(r_clamp[(s, m)]),
                    node_obs_total=node_tots[s], node_obs_clamped=len(negs),
                    node_neg_min_mj=round(float(negs.min()), 5) if len(negs) else "",
                    node_neg_p25_mj=round(float(np.percentile(negs, 25)), 5) if len(negs) else "",
                    node_neg_med_mj=round(float(np.median(negs)), 5) if len(negs) else "",
                    node_neg_p75_mj=round(float(np.percentile(negs, 75)), 5) if len(negs) else "",
                    node_neg_max_mj=round(float(negs.max()), 5) if len(negs) else "",
                    run_diff_min_mj=round(float(rds.min()), 5) if len(rds) else "",
                    run_diff_med_mj=round(float(np.median(rds)), 5) if len(rds) else "",
                    run_diff_max_mj=round(float(rds.max()), 5) if len(rds) else "",
                ))

    return C, R, pd.DataFrame(audit_rows), pd.DataFrame(unclamped_run_rows)


def analyze_chain(C, fw_commit):
    C = C.copy()
    C["t_session_ms"] = np.where(
        C["success"] == 1,
        pd.to_numeric(C["lat_ms"], errors="coerce"),
        C["mac"].map(DEADLINE_MS),
    )
    sum_rows, test_rows = [], []
    for (mac, hops, prr), grp in C.groupby(["mac", "hops", "prr"]):
        for s in SYSTEM_ORDER:
            g = grp[grp["system"] == s]
            if g.empty:
                continue
            k, n = int(g["success"].sum()), len(g)
            wlo, whi = wilson_pct(k, n)
            ok = g[g["success"] == 1]
            lat_med = ok["lat_ms"].median() if len(ok) else np.nan
            lat_lo, lat_hi = boot_ci_1d(ok["lat_ms"].values, np.median) if len(ok) >= 2 else (np.nan, np.nan)
            lat_p95 = float(np.percentile(ok["lat_ms"].values, 95)) if len(ok) else np.nan
            km_m, km_lo, km_hi = km_median_with_ci(g)
            rmst = g["t_session_ms"].mean()
            sum_rows.append(dict(
                fw_commit=fw_commit, mac=mac, hops=hops, prr=prr, system=s,
                n=n, ok=k, hsr_pct=round(100.0 * k / n, 2),
                hsr_ci_lo=round(wlo, 2), hsr_ci_hi=round(whi, 2),
                lat_med_ms=round(lat_med, 1) if not np.isnan(lat_med) else "",
                lat_ci_lo_ms=round(lat_lo, 1) if not np.isnan(lat_lo) else "",
                lat_ci_hi_ms=round(lat_hi, 1) if not np.isnan(lat_hi) else "",
                lat_p95_ms=round(lat_p95, 1) if not np.isnan(lat_p95) else "",
                km_med_ms=km_m, km_ci_lo_ms=km_lo, km_ci_hi_ms=km_hi,
                rmst_ms=round(rmst, 1),
                bytes_tx_med=round(ok["bytes_tx_net"].median(), 1) if len(ok) else "",
                frames_tx_med=round(ok["frames_tx_net"].median(), 1) if len(ok) else "",
                e_radio_med_mj=round(ok["e_radio_net_mj"].median(), 4) if len(ok) else "",
                e_listen_med_mj=round(ok["e_listen_net_mj"].median(), 4) if len(ok) else "",
                e_crypto_med_mj=round(ok["e_crypto_mj"].median(), 4) if len(ok) else "",
                e_total_med_mj=round(ok["e_total_net_mj"].median(), 4) if len(ok) else "",
                e_total_with_listen_med_mj=(
                    "" if mac == "csma"
                    else (round(ok["e_total_with_listen_net_mj"].median(), 4) if len(ok) else "")
                ),
                e_total_with_listen_med_mj_unfiltered=(
                    round(ok["e_total_with_listen_net_mj"].median(), 4) if len(ok) else ""
                ),
                e_total_with_listen_valid=(mac != "csma"),
                e_total_with_listen_note=(
                    "invalid: CSMA net e_listen=0 and E_tot+L excludes e_radio_rx"
                    if mac == "csma" else "valid"
                ),
                e_total_unclamped_med_mj=(
                    round(ok["e_total_unclamped_mj"].median(), 4) if len(ok) else ""
                ),
                e_total_with_listen_unclamped_med_mj=(
                    "" if mac == "csma"
                    else (round(ok["e_total_with_listen_unclamped_mj"].median(), 4) if len(ok) else "")
                ),
            ))

        fam = "chain_csma" if mac == "csma" else "chain_tsch_b0"
        for s1, s0 in CONTRASTS:
            g1, g0 = grp[grp["system"] == s1], grp[grp["system"] == s0]
            base = dict(fw_commit=fw_commit, family=fam, topology=f"chain{hops}_{mac}",
                        mac=mac, hops=hops, prr=prr, sys_1=s1, sys_0=s0,
                        n_1=len(g1), n_0=len(g0))
            k1, k0 = int(g1["success"].sum()), int(g0["success"].sum())
            l1, h1 = wilson_pct(k1, len(g1))
            l0, h0 = wilson_pct(k0, len(g0))
            p_hsr = stats.fisher_exact([[k1, len(g1) - k1], [k0, len(g0) - k0]])[1]
            test_rows.append(dict(base, metric="hsr", test="fisher",
                                  value_1=100.0 * k1 / len(g1), ci_lo_1=l1, ci_hi_1=h1,
                                  value_0=100.0 * k0 / len(g0), ci_lo_0=l0, ci_hi_0=h0,
                                  p=p_hsr, cliffs_delta=np.nan,
                                  valid=True, validity_note="valid",
                                  value_1_unclamped=100.0 * k1 / len(g1),
                                  value_0_unclamped=100.0 * k0 / len(g0),
                                  p_unclamped=p_hsr, cliffs_delta_unclamped=np.nan))
            ok1, ok0 = g1[g1["success"] == 1], g0[g0["success"] == 1]
            u_col_map = {
                "lat_ms": "lat_ms",
                "e_total_net_mj": "e_total_unclamped_mj",
                "e_total_with_listen_net_mj": "e_total_with_listen_unclamped_mj",
            }
            for m in ("lat_ms", "e_total_net_mj", "e_total_with_listen_net_mj"):
                p, cd = mwu(ok1[m], ok0[m])
                um = u_col_map[m]
                pu, cdu = mwu(ok1[um], ok0[um])
                c1 = boot_ci_1d(ok1[m].values, np.median) if m == "lat_ms" else (np.nan, np.nan)
                c0 = boot_ci_1d(ok0[m].values, np.median) if m == "lat_ms" else (np.nan, np.nan)
                is_valid = not (mac == "csma" and m == "e_total_with_listen_net_mj")
                vnote = (
                    "valid" if is_valid
                    else "invalid: CSMA net e_listen=0 and E_tot+L excludes e_radio_rx; excluded from chain_csma Holm"
                )
                test_rows.append(dict(base, metric=m, test="mwu",
                                      value_1=ok1[m].median() if len(ok1) else np.nan,
                                      ci_lo_1=c1[0], ci_hi_1=c1[1],
                                      value_0=ok0[m].median() if len(ok0) else np.nan,
                                      ci_lo_0=c0[0], ci_hi_0=c0[1],
                                      p=p, cliffs_delta=cd,
                                      valid=is_valid, validity_note=vnote,
                                      value_1_unclamped=ok1[um].median() if len(ok1) else np.nan,
                                      value_0_unclamped=ok0[um].median() if len(ok0) else np.nan,
                                      p_unclamped=pu, cliffs_delta_unclamped=cdu))
            km1 = km_median_with_ci(g1)
            km0 = km_median_with_ci(g0)
            p_lr = logrank(g1, g0)
            test_rows.append(dict(base, metric="km_median_session_ms", test="logrank",
                                  value_1=km1[0], ci_lo_1=km1[1], ci_hi_1=km1[2],
                                  value_0=km0[0], ci_lo_0=km0[1], ci_hi_0=km0[2],
                                  p=p_lr, cliffs_delta=np.nan,
                                  valid=True, validity_note="valid",
                                  value_1_unclamped=km1[0], value_0_unclamped=km0[0],
                                  p_unclamped=p_lr, cliffs_delta_unclamped=np.nan))
            r1 = g1.groupby("seed")["t_session_ms"].mean()
            r0 = g0.groupby("seed")["t_session_ms"].mean()
            p_r, cd_r = mwu(r1, r0)
            test_rows.append(dict(base, metric="rmst_session_ms", test="mwu_seed",
                                  value_1=r1.mean(), ci_lo_1=np.nan, ci_hi_1=np.nan,
                                  value_0=r0.mean(), ci_lo_0=np.nan, ci_hi_0=np.nan,
                                  p=p_r, cliffs_delta=cd_r,
                                  valid=True, validity_note="valid",
                                  value_1_unclamped=r1.mean(), value_0_unclamped=r0.mean(),
                                  p_unclamped=p_r, cliffs_delta_unclamped=cd_r))

    S = pd.DataFrame(sum_rows)
    T = pd.DataFrame(test_rows)
    parts = []
    for fam in ("chain_csma", "chain_tsch_b0"):
        sub = T[T["family"] == fam]
        sub = holm_adjust(sub, out_col="p_holm_all144")
        sub = holm_adjust(sub, out_col="p_holm", mask=sub["valid"].values)
        sub = holm_adjust(sub, out_col="p_holm_unclamped", mask=sub["valid"].values, p_col="p_unclamped")
        parts.append(sub)
    return S, pd.concat(parts, ignore_index=True)


def analyze_storm(R, H, fw_commit):
    sum_rows, net_rows, lat_rows = [], [], []
    for s in SYSTEM_ORDER:
        rs = R[R["system"] == s]
        hs = H[H["system"] == s]
        if rs.empty:
            continue
        k, n = int(hs["success"].sum()), len(hs)
        wlo, whi = wilson_pct(k, n)
        ok = hs[hs["success"] == 1]
        med = ok["lat_ms"].median() if len(ok) else np.nan
        mlo, mhi = seed_boot_ci(ok, "lat_ms", np.median) if len(ok) else (np.nan, np.nan)
        p95 = float(np.percentile(ok["lat_ms"].values, 95)) if len(ok) else np.nan
        p95_lo, p95_hi = seed_boot_ci(ok, "lat_ms", lambda x: np.percentile(x, 95)) if len(ok) else (np.nan, np.nan)
        km_m, km_lo, km_hi = km_median_with_ci(hs)
        rmst = hs.groupby("seed")["t_session_ms"].mean().mean()
        sum_rows.append(dict(
            fw_commit=fw_commit, topology="storm20_tsch_b8", system=s,
            runs=len(rs), hs_attempted=n, hs_ok=k,
            hsr_pct=round(100.0 * k / n, 2), hsr_ci_lo=round(wlo, 2), hsr_ci_hi=round(whi, 2),
            lat_med_ms=round(med, 1) if not np.isnan(med) else "",
            lat_med_ci_lo_ms=round(mlo, 1) if not np.isnan(mlo) else "",
            lat_med_ci_hi_ms=round(mhi, 1) if not np.isnan(mhi) else "",
            lat_p95_ms=round(p95, 1) if not np.isnan(p95) else "",
            lat_p95_ci_lo_ms=round(p95_lo, 1) if not np.isnan(p95_lo) else "",
            lat_p95_ci_hi_ms=round(p95_hi, 1) if not np.isnan(p95_hi) else "",
            km_med_ms=km_m, km_ci_lo_ms=km_lo, km_ci_hi_ms=km_hi,
            rmst_ms=round(rmst, 1),
            pdr_storm_mean=round(rs["pdr_storm"].mean(), 2),
            pdr_cool_mean=round(rs["pdr_cool"].mean(), 2),
            psw_rate_mean=round(rs["psw_rate"].mean(), 4),
            tsch_leave_storm_mean=round(rs["tsch_leave_storm"].mean(), 2),
            tsch_leave_cool_mean=round(rs["tsch_leave_cool"].mean(), 2),
            bytes_tx_mean=round(rs["bytes_tx_net"].mean(), 1),
            frames_tx_mean=round(rs["frames_tx_net"].mean(), 1),
            e_radio_mean_mj=round(rs["e_radio_net_mj"].mean(), 2),
            e_listen_mean_mj=round(rs["e_listen_net_mj"].mean(), 2),
            e_crypto_mean_mj=round(rs["e_crypto_mj"].mean(), 2),
            e_per_node_net_mean_mj=round(rs["e_per_node_net_mj"].mean(), 2),
            e_per_node_with_listen_mean_mj=round(rs["e_per_node_with_listen_net_mj"].mean(), 2),
            e_radio_unclamped_mean_mj=round(rs["e_radio_unclamped_mj"].mean(), 2),
            e_listen_unclamped_mean_mj=round(rs["e_listen_unclamped_mj"].mean(), 2),
            e_per_node_unclamped_mean_mj=round(rs["e_per_node_unclamped_mj"].mean(), 2),
            e_per_node_with_listen_unclamped_mean_mj=round(rs["e_per_node_with_listen_unclamped_mj"].mean(), 2),
        ))

    net_metrics = (
        "hsr_pct", "pdr_storm", "pdr_cool", "psw_rate",
        "tsch_leave_storm", "tsch_leave_cool",
        "e_per_node_net_mj", "e_per_node_with_listen_net_mj",
    )
    u_storm_map = {
        "e_per_node_net_mj": "e_per_node_unclamped_mj",
        "e_per_node_with_listen_net_mj": "e_per_node_with_listen_unclamped_mj",
    }
    for s1, s0 in CONTRASTS:
        x1, x0 = R[R["system"] == s1], R[R["system"] == s0]
        d1, d0 = H[H["system"] == s1], H[H["system"] == s0]
        for m in net_metrics:
            p, cd = mwu(x1[m], x0[m])
            um = u_storm_map.get(m, m)
            pu, cdu = mwu(x1[um], x0[um])
            if m == "hsr_pct":
                c1 = wilson_pct(int(d1["success"].sum()), len(d1))
                c0 = wilson_pct(int(d0["success"].sum()), len(d0))
            else:
                c1 = boot_ci_1d(x1[m].values)
                c0 = boot_ci_1d(x0[m].values)
            net_rows.append(dict(
                fw_commit=fw_commit, family="storm_net", topology="storm20_tsch_b8",
                sys_1=s1, sys_0=s0, metric=m, test="mwu_run",
                inference_role="primary_network",
                n_1=len(x1), n_0=len(x0),
                value_1=x1[m].mean(), ci_lo_1=c1[0], ci_hi_1=c1[1],
                value_0=x0[m].mean(), ci_lo_0=c0[0], ci_hi_0=c0[1],
                p=p, cliffs_delta=cd,
                value_1_unclamped=x1[um].mean(), value_0_unclamped=x0[um].mean(),
                p_unclamped=pu, cliffs_delta_unclamped=cdu,
            ))
        ok1, ok0 = d1[d1["success"] == 1], d0[d0["success"] == 1]
        a1 = ok1.groupby("seed")["lat_ms"].median()
        a0 = ok0.groupby("seed")["lat_ms"].median()
        p_m, cd_m = mwu(a1, a0)
        c1 = seed_boot_ci(ok1, "lat_ms", np.median) if len(ok1) else (np.nan, np.nan)
        c0 = seed_boot_ci(ok0, "lat_ms", np.median) if len(ok0) else (np.nan, np.nan)
        lat_rows.append(dict(
            fw_commit=fw_commit, family="storm_latency", topology="storm20_tsch_b8",
            sys_1=s1, sys_0=s0, metric="lat_med_successful_ms", test="mwu_seed_median",
            inference_role="secondary_successful_only",
            n_1=len(d1), n_0=len(d0),
            value_1=ok1["lat_ms"].median() if len(ok1) else np.nan, ci_lo_1=c1[0], ci_hi_1=c1[1],
            value_0=ok0["lat_ms"].median() if len(ok0) else np.nan, ci_lo_0=c0[0], ci_hi_0=c0[1],
            p=p_m, cliffs_delta=cd_m,
            value_1_unclamped=ok1["lat_ms"].median() if len(ok1) else np.nan,
            value_0_unclamped=ok0["lat_ms"].median() if len(ok0) else np.nan,
            p_unclamped=p_m, cliffs_delta_unclamped=cd_m,
        ))
        r1 = d1.groupby("seed")["t_session_ms"].mean()
        r0 = d0.groupby("seed")["t_session_ms"].mean()
        p_r, cd_r = mwu(r1, r0)
        lat_rows.append(dict(
            fw_commit=fw_commit, family="storm_latency", topology="storm20_tsch_b8",
            sys_1=s1, sys_0=s0, metric="rmst_session_ms", test="mwu_seed",
            inference_role="primary_latency_seed_rmst",
            n_1=len(d1), n_0=len(d0),
            value_1=r1.mean(), ci_lo_1=np.nan, ci_hi_1=np.nan,
            value_0=r0.mean(), ci_lo_0=np.nan, ci_hi_0=np.nan,
            p=p_r, cliffs_delta=cd_r,
            value_1_unclamped=r1.mean(), value_0_unclamped=r0.mean(),
            p_unclamped=p_r, cliffs_delta_unclamped=cd_r,
        ))
        km1 = km_median_with_ci(d1)
        km0 = km_median_with_ci(d0)
        p_lr = logrank(d1, d0)
        lat_rows.append(dict(
            fw_commit=fw_commit, family="storm_latency", topology="storm20_tsch_b8",
            sys_1=s1, sys_0=s0, metric="km_median_session_ms", test="logrank",
            inference_role="supportive_handshake_logrank_ignores_within_seed_dependence",
            n_1=len(d1), n_0=len(d0),
            value_1=km1[0], ci_lo_1=km1[1], ci_hi_1=km1[2],
            value_0=km0[0], ci_lo_0=km0[1], ci_hi_0=km0[2],
            p=p_lr, cliffs_delta=np.nan,
            value_1_unclamped=km1[0], value_0_unclamped=km0[0],
            p_unclamped=p_lr, cliffs_delta_unclamped=np.nan,
        ))

    S = pd.DataFrame(sum_rows)
    tn = holm_adjust(pd.DataFrame(net_rows))
    tn = holm_adjust(tn, out_col="p_holm_unclamped", p_col="p_unclamped")
    tl = holm_adjust(pd.DataFrame(lat_rows))
    tl = holm_adjust(tl, out_col="p_holm_unclamped", p_col="p_unclamped")
    T = pd.concat([tn, tl], ignore_index=True)
    return S, T


def main():
    C = pd.read_csv(os.path.join(OUT, "K1_chain_runs.csv"))
    R = pd.read_csv(os.path.join(OUT, "K1_storm_runs.csv"))
    H = pd.read_csv(os.path.join(OUT, "K1_storm_handshakes.csv"))
    fw_commit = str(C["fw_commit"].iloc[0])

    C, R, audit, uruns = compute_tsch_unclamped(C, R, fw_commit)
    cs, ct = analyze_chain(C, fw_commit)
    ss, st = analyze_storm(R, H, fw_commit)

    for name, df in (
        ("K1_tsch_clamping_audit.csv", audit),
        ("K1_tsch_unclamped_runs.csv", uruns),
        ("summary_K1_chain.csv", cs),
        ("summary_K1_chain_tests.csv", ct),
        ("summary_K1_storm.csv", ss),
        ("summary_K1_storm_tests.csv", st),
    ):
        p = os.path.join(OUT, name)
        df.to_csv(p, index=False, float_format="%.6g")
        print(f"wrote {os.path.relpath(p, ROOT)} ({len(df)} rows)")
    c_chg = int(((ct["p_holm"] - ct["p_holm_unclamped"]).abs() > 1e-12).sum())
    s_chg = int(((st["p_holm"] - st["p_holm_unclamped"]).abs() > 1e-12).sum())
    print(f"Unclamped p_holm changes: chain={c_chg}/{len(ct)}, storm={s_chg}/{len(st)}")
    print("Holm family sizes (valid / total):",
          ct.groupby("family")["valid"].agg(["sum", "count"]).to_dict("index"),
          st.groupby("family").size().to_dict())


if __name__ == "__main__":
    main()
