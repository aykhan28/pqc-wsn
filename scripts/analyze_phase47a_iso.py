#!/usr/bin/env python3
"""Phase 4.7a, Step 2: isolation of the two PQCW_FIX47 fixes and re-runs of the
TSCH benchmarks affected by the Orchestra defect (contiki-ng/contiki-ng #3354).

Inputs (read-only): logs/runs/{H47,H47o,F47,E47,Gdiag_all,G}, the Phase 4.6 /
4.5 CSVs in experiments/results/ (never written). Outputs, all under
experiments/results/phase4_7a/:

  H_orchestra_only.csv, H_orchestra_only_nodes.csv   Experiment H TSCH, Orchestra fix only
  H_three_arms.csv            Phase 4.6 vs. Orchestra only vs. both fixes, Holm
  H_three_arms_summary.csv    per arm and system, incl. p95 latency with seed-bootstrap CI
  F47_tsch_runs.csv, F47_tsch_nodes.csv, summary_F47_tsch.csv   Experiment F TSCH, fixed
  F47_identity.csv            spot-check runs F47 vs. H47 (identical logs)
  E47_handshakes.csv, E47_runs.csv, summary_E47_vs_E.csv, E47_failures.csv
  G_guard_atk_mechanism.csv, summary_G_mechanism.csv   failure mechanism under attack
  p95_seed_ci_all.csv         pooled p95 latency with seed-bootstrap CI for every cell
                              of every handshake / node CSV (all phases)
"""
import glob
import hashlib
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
import run_experiments as rx  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "experiments", "results", "phase4_7a")
OLD = os.path.join(ROOT, "experiments", "results")
RUNS = os.path.join(ROOT, "logs", "runs")
KV = re.compile(r"(\w+)=(-?[\w.]+)")
N_BOOT = 4000
BOOT_SEED = 20261227
H_METRICS = ("hsr", "pdr_storm", "pdr_cool", "psw_rate", "tsch_leave_storm", "e_per_node_net_mj")


def write(df, name):
    df.to_csv(os.path.join(OUT, name), index=False, float_format="%.6g")


def p95_seed_ci(d, lat="lat_ms", seed="seed", n=N_BOOT):
    """p95 of the pooled successful latencies and its 95 % CI from a bootstrap
    over seeds (seeds resampled with replacement, handshakes pooled)."""
    d = d[d[lat].notna()]
    groups = [g[lat].values for _, g in d.groupby(seed)]
    if not groups:
        return np.nan, np.nan, np.nan
    pooled = np.percentile(np.concatenate(groups), 95)
    if len(groups) < 2:
        return pooled, np.nan, np.nan
    rng = np.random.default_rng(BOOT_SEED)  # same data -> same CI in every table
    bs = []
    for _ in range(n):
        idx = rng.integers(0, len(groups), len(groups))
        bs.append(np.percentile(np.concatenate([groups[i] for i in idx]), 95))
    return pooled, np.percentile(bs, 2.5), np.percentile(bs, 97.5)


def parse_mesh(exp):
    old = p45.RES
    with tempfile.TemporaryDirectory() as tmp:
        p45.RES = tmp
        try:
            N, R = p45.parse_mesh(exp)
        finally:
            p45.RES = old
    R = R.copy()
    R["psw_rate"] = R.psw_storm / R.storm_s * 100 / 20
    return N, R


def logs_md5(path, prefix="PQCW_HS"):
    h = hashlib.md5()
    for line in open(path, errors="replace"):
        p = line.split(":", 2)
        if len(p) == 3 and p[2].startswith(prefix):
            h.update(line.encode())
    return h.hexdigest()


# --------------------------------------------------------------------------
# Experiment H: three arms
# --------------------------------------------------------------------------
def arm_summary(N, R, arm):
    rows = []
    for s, g in R.groupby("system"):
        nn = N[N.system == s]
        ok = int(nn.success.sum())
        lo, hi = ar.wilson(ok, len(nn))
        lat = nn[nn.success == 1]
        q, qlo, qhi = p95_seed_ci(lat)
        row = dict(arm=arm, system=s, runs=len(g), handshakes=len(nn), hsr=100 * ok / len(nn),
                   hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi, lat_med_ms=lat.lat_ms.median(),
                   lat_p95_ms=q, lat_p95_ci_lo=qlo, lat_p95_ci_hi=qhi)
        for m in ("pdr_storm", "pdr_cool", "psw_rate", "tsch_leave_storm", "e_per_node_net_mj",
                  "storm_s"):
            row[m] = g[m].mean()
        rows.append(row)
    return rows


def exp_h_arms():
    N0 = pd.read_csv(os.path.join(OLD, "H_nodes.csv"))
    R0 = pd.read_csv(os.path.join(OLD, "H_runs.csv"))
    N0, R0 = N0[N0.mac == "tsch"], R0[R0.mac == "tsch"].copy()
    R0["psw_rate"] = R0.psw_storm / R0.storm_s * 100 / 20
    No, Ro = parse_mesh("H47o")
    write(Ro, "H_orchestra_only.csv")
    write(No, "H_orchestra_only_nodes.csv")
    Nb, Rb = parse_mesh("H47")
    arms = {"phase46": (N0, R0), "orchestra_only": (No, Ro), "both_fixes": (Nb, Rb)}
    S = pd.DataFrame([r for a, (n, r) in arms.items() for r in arm_summary(n, r, a)])
    write(S, "H_three_arms_summary.csv")
    tests = []
    for s in sorted(Rb.system.unique()):
        for m in H_METRICS:
            v = {a: r[r.system == s].sort_values("seed")[m].values for a, (n, r) in arms.items()}
            for a, b in (("orchestra_only", "phase46"), ("both_fixes", "orchestra_only"),
                         ("both_fixes", "phase46")):
                u = stats.mannwhitneyu(v[a], v[b], alternative="two-sided")
                tests.append(dict(system=s, metric=m, a=a, b=b, mean_a=v[a].mean(),
                                  mean_b=v[b].mean(), diff=v[a].mean() - v[b].mean(),
                                  p=u.pvalue, cliffs_delta=ar.cliffs_delta(v[a], v[b])))
    T = pd.DataFrame(tests)
    T["p_holm"] = ar.holm(T.p.values)
    # Share of the total change (both - phase46) obtained with the Orchestra fix alone.
    tot = T[(T.a == "both_fixes") & (T.b == "phase46")].set_index(["system", "metric"])["diff"]
    orc = T[(T.a == "orchestra_only") & (T.b == "phase46")].set_index(["system", "metric"])["diff"]
    share = (orc / tot).rename("orchestra_share").reset_index()
    T = T.merge(share, on=["system", "metric"], how="left")
    write(T, "H_three_arms.csv")
    # Per-seed identity of the two fixed arms (the FAILED fix rarely fires in the mesh).
    m = Ro.merge(Rb, on=["system", "seed"], suffixes=("_o", "_b"))
    ident = int(sum((m[f"{c}_o"] == m[f"{c}_b"]).all() for c in ("hsr",)))
    same = int(((m.hsr_o == m.hsr_b) & (m.pdr_storm_o == m.pdr_storm_b)
                & (m.pdr_cool_o == m.pdr_cool_b)).sum())
    return S, T, same, len(m), ident


# --------------------------------------------------------------------------
# PQ-Frag contribution in the TSCH storm, per Orchestra arm: (c) vs. (a)
def exp_pqfrag_contrib():
    r0 = pd.read_csv(os.path.join(OLD, "H_runs.csv"))
    arms = {"phase46": r0[r0.mac == "tsch"],
            "orchestra_only": pd.read_csv(os.path.join(OUT, "H_orchestra_only.csv")),
            "both_fixes": pd.read_csv(os.path.join(OUT, "H47_runs.csv"))}
    tests = []
    for arm, r in arms.items():
        for m in ("hsr", "pdr_storm", "pdr_cool"):
            c = r[r.system == "kem_auth_pqfrag"].sort_values("seed")[m].values
            a = r[r.system == "baseline_sig"].sort_values("seed")[m].values
            u = stats.mannwhitneyu(c, a, alternative="two-sided")
            tests.append(dict(arm=arm, metric=m, mean_c=c.mean(), mean_a=a.mean(),
                              diff=c.mean() - a.mean(), p=u.pvalue,
                              cliffs_delta=ar.cliffs_delta(c, a)))
    T = pd.DataFrame(tests)
    T["p_holm"] = ar.holm(T.p.values)
    write(T, "H_pqfrag_vs_baseline_tsch.csv")
    return T


# --------------------------------------------------------------------------
# Experiment F (TSCH) on the fixed firmware
# --------------------------------------------------------------------------
def exp_f47():
    # The Experiment F TSCH storm is identical to Experiment H TSCH without admission
    # (Phase 4.6: per-seed identical results); its fixed-firmware runs are therefore
    # the H47 runs of (a), (c), (d). F47 holds spot-check runs that confirm this.
    rows = []
    for d in sorted(glob.glob(os.path.join(RUNS, "F47", "*"))):
        n = os.path.basename(d)
        f, h = os.path.join(d, "COOJA.testlog"), os.path.join(RUNS, "H47", n, "COOJA.testlog")
        if os.path.exists(f) and os.path.exists(h):
            rows.append(dict(run=n, md5_f47=logs_md5(f, "PQCW_"), md5_h47=logs_md5(h, "PQCW_"),
                             identical=int(logs_md5(f, "PQCW_") == logs_md5(h, "PQCW_"))))
    I = pd.DataFrame(rows)
    write(I, "F47_identity.csv")
    N, R = parse_mesh("H47")
    N, R = N[N.system != "full_adaptive_adm"], R[R.system != "full_adaptive_adm"]
    write(R, "F47_tsch_runs.csv")
    write(N, "F47_tsch_nodes.csv")
    F0 = pd.read_csv(os.path.join(OLD, "F_runs.csv"))
    F0 = F0[F0.mac == "tsch"]
    Fn0 = pd.read_csv(os.path.join(OLD, "F_nodes.csv"))
    Fn0 = Fn0[Fn0.mac == "tsch"]
    rows = []
    for s in sorted(R.system.unique()):
        for lab, nn, rr in (("phase45", Fn0[Fn0.system == s], F0[F0.system == s]),
                            ("fixed", N[N.system == s], R[R.system == s])):
            ok = int(nn.success.sum())
            q, qlo, qhi = p95_seed_ci(nn[nn.success == 1])
            rows.append(dict(firmware=lab, system=s, runs=len(rr), hsr=100 * ok / len(nn),
                             pdr_storm=rr.pdr_storm.mean(), pdr_cool=rr.pdr_cool.mean(),
                             lat_med_ms=nn[nn.success == 1].lat_ms.median(), lat_p95_ms=q,
                             lat_p95_ci_lo=qlo, lat_p95_ci_hi=qhi,
                             e_per_node_net_mj=rr.e_per_node_net_mj.mean()))
    S = pd.DataFrame(rows)
    tests = []
    for s in sorted(R.system.unique()):
        for m in ("hsr", "pdr_storm", "pdr_cool"):
            x, y = R[R.system == s][m], F0[F0.system == s][m]
            u = stats.mannwhitneyu(x, y, alternative="two-sided")
            tests.append(dict(system=s, metric=m, mean_phase45=y.mean(), mean_fixed=x.mean(),
                              p=u.pvalue, cliffs_delta=ar.cliffs_delta(x, y)))
    T = pd.DataFrame(tests)
    T["p_holm"] = ar.holm(T.p.values)
    write(S, "summary_F47_tsch.csv")
    write(T, "summary_F47_tsch_tests.csv")
    return S, T, I


# --------------------------------------------------------------------------
# Experiment E (TSCH, RX <= 0.75) on the fixed firmware
# --------------------------------------------------------------------------
def exp_e47():
    old_res, old_ar = rx.RES_DIR, ar.RES
    rx.RES_DIR, ar.RES = OUT, OUT
    try:
        rx.parse("E47")
        E1 = ar.load("E47")
    finally:
        rx.RES_DIR, ar.RES = old_res, old_ar
    E0 = ar.load("E")
    E0 = E0[(E0.mac == "tsch") & (E0.prr <= 0.75)]
    rows = []
    for (prr, s), g0 in E0.groupby(["prr", "system"]):
        g1 = E1[(E1.prr == prr) & (E1.system == s)]
        for lab, g in (("phase45", g0), ("fixed", g1)):
            ok = int(g.success.sum())
            lo, hi = ar.wilson(ok, len(g))
            q, qlo, qhi = p95_seed_ci(g[g.success == 1].assign(lat_ms=lambda x: x.lat_ms))
            rows.append(dict(firmware=lab, prr=prr, system=s, n=len(g), ok=ok,
                             fail_deadline=int((g.status_i == "FAIL_DEADLINE").sum()),
                             fail_tx=int((g.status_i == "FAIL_TX").sum()),
                             fail_other=int(((g.success == 0) & ~g.status_i.isin(
                                 ["FAIL_DEADLINE", "FAIL_TX"])).sum()),
                             hsr=100 * ok / len(g), hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi,
                             lat_med_ms=g[g.success == 1].lat_ms.median(), lat_p95_ms=q,
                             lat_p95_ci_lo=qlo, lat_p95_ci_hi=qhi,
                             e_total_mj=g[g.success == 1].e_total_mj.mean()))
    S = pd.DataFrame(rows)
    write(S, "summary_E47_vs_E.csv")
    # Per-handshake outcome of the Phase 4.5 failures on the fixed firmware.
    f0 = E0[E0.success == 0][["prr", "system", "seed", "status_i"]]
    f1 = E1[["prr", "system", "seed", "status_i", "success"]]
    F = f0.merge(f1, on=["prr", "system", "seed"], how="left", suffixes=("_phase45", "_fixed"))
    write(F, "E47_failures.csv")
    return S, F, E0, E1


# --------------------------------------------------------------------------
# Experiment G: failure mechanism of the guarded PQ-Frag under attack
# --------------------------------------------------------------------------
def exp_g_mechanism():
    rows, ident = [], []
    for d in sorted(glob.glob(os.path.join(RUNS, "Gdiag_all", "*"))):
        name = os.path.basename(d)
        log = os.path.join(d, "COOJA.testlog")
        g_log = os.path.join(RUNS, "G", name, "COOJA.testlog")
        if not os.path.exists(log):
            continue
        ident.append(dict(run=name, identical=int(os.path.exists(g_log) and
                                                  logs_md5(log) == logs_md5(g_log))))
        mac = "tsch" if "_tsch_" in name else "csma"
        seed = int(name.rsplit("_s", 1)[1])
        txe, hs = [], {}
        for line in open(log, errors="replace"):
            p = line.split(":", 2)
            if len(p) < 3 or not p[0].isdigit():
                continue
            t, nid, msg = int(p[0]) / 1e6, int(p[1]), p[2]
            if msg.startswith("PQCW_TXE"):
                kv = dict(KV.findall(msg))
                kv["ev"] = msg.split("ev=")[1].split()[0]
                txe.append((t, nid, kv))
            elif msg.startswith("PQCW_HS") and "role=I" in msg:
                kv = dict(KV.findall(msg))
                hs[int(kv["seq"])] = (t, kv)
        for seq, (t_end, kv) in sorted(hs.items()):
            if kv.get("status") == "OK":
                continue
            ev_i = [(t, k) for t, n, k in txe if n == 4 and int(k["seq"]) == seq]
            t0 = min((t for t, k in ev_i if k["ev"] == "start"), default=np.nan)
            fb_failed = [(t, k) for t, k in ev_i if k["ev"] == "fb" and int(k["b"]) == 3]
            rto_failed = [(t, k) for t, k in ev_i if k["ev"] == "txfail"]
            starts = [int(k["a"]) for t, k in ev_i if k["ev"] == "start"]
            # Responder (node 1) transfer failures in the same time span.
            ev_r = [(t, k) for t, n, k in txe if n == 1 and t0 <= t <= t_end]
            fb_failed_r = [(t, k) for t, k in ev_r if k["ev"] == "fb" and int(k["b"]) == 3]
            t_fail = fb_failed[0][0] if fb_failed else np.nan
            # Which initiator message failed: 1 = M1, 2 = M3 (order of transfer starts
            # within the handshake), and the handshake state at that moment.
            n_start = sum(1 for t, k in ev_i if k["ev"] == "start" and t <= t_fail)
            hs_state = int(fb_failed[0][1]["hs"]) if fb_failed else np.nan
            rnd = int(fb_failed[0][1]["rnd"]) if fb_failed else np.nan
            if fb_failed and not rto_failed:
                mech = "round_limit_feedback_failed_ignored"
            elif rto_failed:
                mech = "round_limit_rto_failed"
            elif fb_failed_r:
                mech = "responder_round_limit"
            else:
                mech = "other"
            rows.append(dict(run=name, mac=mac, seed=seed, seq=seq, status_i=kv.get("status"),
                             restarts=int(kv.get("restarts", 0)), rounds_i=kv.get("rounds", ""),
                             hs_start_s=t0, hs_end_s=t_end, fb_failed_events=len(fb_failed),
                             fb_failed_msg_id=starts[-1] if starts else np.nan,
                             failed_message={1: "M1", 2: "M3"}.get(n_start, str(n_start))
                             if fb_failed else "",
                             hs_state_at_fail=hs_state,
                             failed_round=rnd, t_failed_s=t_fail - t0,
                             hang_s=t_end - t_fail if fb_failed else np.nan,
                             rto_failed_events=len(rto_failed),
                             responder_fb_failed=len(fb_failed_r), mechanism=mech))
    M = pd.DataFrame(rows)
    write(M, "G_guard_atk_mechanism.csv")
    I = pd.DataFrame(ident)
    S = M.groupby(["mac", "mechanism", "status_i"]).agg(
        n=("seq", "size"), restarts=("restarts", "sum"),
        t_failed_med_s=("t_failed_s", "median"), hang_med_s=("hang_s", "median"),
        failed_m1=("failed_message", lambda x: int((x == "M1").sum())),
        failed_m3=("failed_message", lambda x: int((x == "M3").sum())),
        failed_round_med=("failed_round", "median")).reset_index()
    write(S, "summary_G_mechanism.csv")
    return M, S, I


P95_SOURCES = (
    (OLD, ("A", "A1152", "Areg", "B", "C", "D", "D2", "E", "G"), "_handshakes.csv"),
    (OLD, ("F", "H"), "_nodes.csv"),
    (OUT, ("E47",), "_handshakes.csv"),
    (OUT, ("F47_tsch", "H47", "H_orchestra_only"), "_nodes.csv"),
)
P95_KEYS = ("scen", "system", "mac", "hops", "prr", "qbuf")


def exp_p95_all():
    """Seed-bootstrap 95 % CI of every pooled p95 latency (successful handshakes)."""
    rows = []
    for base, names, suffix in P95_SOURCES:
        for name in names:
            path = os.path.join(base, name + suffix)
            if not os.path.exists(path):
                continue
            d = pd.read_csv(path)
            d = d[d.success == 1]
            keys = [k for k in P95_KEYS if k in d.columns]
            for cell, g in d.groupby(keys, dropna=False):
                q, lo, hi = p95_seed_ci(g)
                rows.append(dict(source=name, **dict(zip(keys, cell)),
                                 seeds=g.seed.nunique(), handshakes=len(g),
                                 per_seed=round(len(g) / g.seed.nunique(), 2),
                                 lat_p95_ms=q, lat_p95_ci_lo=lo, lat_p95_ci_hi=hi))
    P = pd.DataFrame(rows)
    write(P, "p95_seed_ci_all.csv")
    return P


def main():
    os.makedirs(OUT, exist_ok=True)
    pd.set_option("display.width", 250)
    what = sys.argv[1:] or ["h", "f", "e", "g"]
    if "h" in what:
        S, T, same, n, _ = exp_h_arms()
        print(S.round(2).to_string())
        print(T.round(4).to_string())
        print(f"orchestra_only == both_fixes (HSR and PDR) in {same}/{n} runs")
    if "f" in what:
        S, T, I = exp_f47()
        print(S.round(2).to_string())
        print(T.round(4).to_string())
        print(I.to_string())
    if "e" in what:
        S, F, E0, E1 = exp_e47()
        print(S.round(2).to_string())
        print(F.to_string())
    if "p95" in what:
        P = exp_p95_all()
        print(len(P), "cells;", P.groupby("source").size().to_dict())
    if "pq" in what:
        print(exp_pqfrag_contrib().round(4).to_string())
    if "g" in what:
        M, S, I = exp_g_mechanism()
        print(S.to_string())
        print("replays identical to G:", int(I.identical.sum()), "/", len(I))


if __name__ == "__main__":
    main()
