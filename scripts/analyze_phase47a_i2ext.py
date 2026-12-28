#!/usr/bin/env python3
"""Phase 4.7a addendum: I2 (20-node TSCH storm, BURST 0/4/8) handshake latency and
the burst-mode recovery diagnosis (I2diag).

lat:  (1) successful handshakes only: pooled median and p95 with seed-bootstrap
      95 % CIs, Mann-Whitney U on the per-seed medians;
      (2) all handshakes, time to success with failures censored at the handshake
      deadline: Kaplan-Meier median with a seed-bootstrap 95 % CI and the log-rank
      test. Two time origins: the session start (PQCW_START, as lat_ms) and the
      scheduled start (first admission check, i.e. including admission deferrals).
      BURST 4 and BURST 8 vs. BURST 0 per system. The log-rank test treats the
      handshakes of one run as independent; a seed-level check compares the
      per-seed restricted mean time to success (up to the deadline, session
      origin) with Mann-Whitney U. Holm over all 16 tests.
diag: per-node counters of the queue / transmission probe (PQCW_QP, PQCW_QPC),
      burst slots (PQCW_BST), burst slots that replace the node's own unicast Rx
      cell (PQCW_BSK) matched with neighbour NOACKs (PQCW_NAK), 6LoWPAN buffer
      drops; storm phase only. Descriptive (3 seeds), no tests.

Writes only to experiments/results/phase4_7a/.
"""
import os
import re
import sys
from collections import defaultdict

import numpy as np
import pandas as pd
from scipy import stats

sys.path.insert(0, os.path.dirname(__file__))
import analyze_phase47a_iso as iso  # noqa: E402
import analyze_results as ar  # noqa: E402

OUT = iso.OUT
RUNS = iso.RUNS
DEADLINE_MS = 900_000.0     # HS_DEADLINE_S of the mesh firmware
N_BOOT = 2000
BOOT_SEED = 20261228
KV = re.compile(r"(\w+)=(-?[\w.]+)")
SYSTEMS = ("kem_auth_pqfrag", "full_adaptive_adm")


def write(df, name):
    df.to_csv(os.path.join(OUT, name), index=False, float_format="%.6g")


def lines(path, prefixes):
    with open(path, errors="replace") as f:
        for ln in f:
            parts = ln.rstrip("\n").split(":", 2)
            if len(parts) < 3:
                continue
            msg = parts[2]
            for p in prefixes:
                if msg.startswith(p):
                    yield int(parts[0]), int(parts[1]), p, dict(KV.findall(msg))
                    break


# --------------------------------------------------------------------------
# Step 1: latency
def start_times(run):
    """Per sensor: scheduled start (first admission check or session start) and
    session start (PQCW_START seq=0), simulation time in ms."""
    sched, start = {}, {}
    for t, nid, p, kv in lines(os.path.join(RUNS, "I2", run, "COOJA.testlog"),
                               ("PQCW_ADM", "PQCW_START")):
        if p == "PQCW_ADM" and kv.get("what") != "start":
            continue
        if p == "PQCW_START" and kv.get("seq") != "0":
            continue
        sched.setdefault(nid, t / 1000.0)
        if p == "PQCW_START":
            start.setdefault(nid, t / 1000.0)
    return sched, start


def km(t, e):
    """Kaplan-Meier survival of 'not yet successful'; returns (times, S)."""
    order = np.argsort(t, kind="stable")
    t, e = t[order], e[order]
    ut = np.unique(t[e == 1])
    s, S = 1.0, []
    for u in ut:
        at_risk = np.sum(t >= u)
        d = np.sum((t == u) & (e == 1))
        s *= 1.0 - d / at_risk
        S.append(s)
    return ut, np.array(S)


def km_median(t, e):
    ut, S = km(t, e)
    idx = np.nonzero(S <= 0.5)[0]
    return ut[idx[0]] if len(idx) else np.inf


def km_median_ci(d, tcol, ecol):
    groups = [(g[tcol].values, g[ecol].values) for _, g in d.groupby("seed")]
    rng = np.random.default_rng(BOOT_SEED)
    bs = []
    for _ in range(N_BOOT):
        idx = rng.integers(0, len(groups), len(groups))
        t = np.concatenate([groups[i][0] for i in idx])
        e = np.concatenate([groups[i][1] for i in idx])
        bs.append(km_median(t, e))
    # 'higher' / 'lower' keep a median that is not reached (inf) as inf.
    return np.percentile(bs, 2.5, method="lower"), np.percentile(bs, 97.5, method="higher")


def median_seed_ci(d):
    groups = [g.lat_ms.values for _, g in d.groupby("seed")]
    rng = np.random.default_rng(BOOT_SEED)
    bs = [np.median(np.concatenate([groups[i] for i in rng.integers(0, len(groups),
                                                                       len(groups))]))
          for _ in range(N_BOOT)]
    return np.percentile(bs, 2.5), np.percentile(bs, 97.5)


def latency():
    N = pd.read_csv(os.path.join(OUT, "I2_nodes.csv"))
    rows = []
    for run, g in N.groupby("run"):
        sched, start = start_times(run)
        for _, r in g.iterrows():
            n = int(r.node)
            t0 = start.get(n)
            ts = sched.get(n, t0)
            defer = (t0 - ts) if t0 is not None else np.nan
            ok = int(r.success)
            rows.append(dict(run=run, system=r.system, burst=int(r.burst), seed=int(r.seed),
                             node=n, depth=r.depth, success=ok, lat_ms=r.lat_ms,
                             defer_ms=defer,
                             t_session_ms=r.lat_ms if ok else DEADLINE_MS,
                             t_sched_ms=(defer + (r.lat_ms if ok else DEADLINE_MS))))
    H = pd.DataFrame(rows)
    write(H, "I2_handshake_times.csv")
    summ, tests = [], []
    for s in SYSTEMS:
        for b in (0, 4, 8):
            d = H[(H.system == s) & (H.burst == b)]
            ok = d[d.success == 1]
            q, qlo, qhi = iso.p95_seed_ci(ok)
            mlo, mhi = median_seed_ci(ok)
            row = dict(system=s, burst=b, handshakes=len(d), successes=len(ok),
                       lat_med_ms=ok.lat_ms.median(), lat_med_ci_lo=mlo, lat_med_ci_hi=mhi,
                       lat_p95_ms=q, lat_p95_ci_lo=qlo, lat_p95_ci_hi=qhi,
                       defer_mean_ms=d.defer_ms.mean())
            for o in ("session", "sched"):
                tcol = f"t_{o}_ms"
                row[f"km_med_{o}_ms"] = km_median(d[tcol].values, d.success.values)
                row[f"km_med_{o}_ci_lo"], row[f"km_med_{o}_ci_hi"] = km_median_ci(
                    d, tcol, "success")
            summ.append(row)
        d0 = H[(H.system == s) & (H.burst == 0)]
        for b in (4, 8):
            d1 = H[(H.system == s) & (H.burst == b)]
            m0 = d0[d0.success == 1].groupby("seed").lat_ms.median().values
            m1 = d1[d1.success == 1].groupby("seed").lat_ms.median().values
            u = stats.mannwhitneyu(m1, m0, alternative="two-sided")
            tests.append(dict(system=s, burst=b, test="mwu_seed_median_successful",
                              stat_b=np.median(m1), stat_0=np.median(m0), p=u.pvalue,
                              cliffs_delta=ar.cliffs_delta(m1, m0)))
            # Seed-level check (handshakes of one run are not independent): restricted
            # mean time to success up to the deadline, session origin, per seed.
            r0 = d0.groupby("seed").t_session_ms.mean().values
            r1 = d1.groupby("seed").t_session_ms.mean().values
            u = stats.mannwhitneyu(r1, r0, alternative="two-sided")
            tests.append(dict(system=s, burst=b, test="mwu_seed_rmst_session",
                              stat_b=r1.mean(), stat_0=r0.mean(), p=u.pvalue,
                              cliffs_delta=ar.cliffs_delta(r1, r0)))
            for o in ("session", "sched"):
                tcol = f"t_{o}_ms"
                x = stats.CensoredData(uncensored=d1[d1.success == 1][tcol].values,
                                       right=d1[d1.success == 0][tcol].values)
                y = stats.CensoredData(uncensored=d0[d0.success == 1][tcol].values,
                                       right=d0[d0.success == 0][tcol].values)
                r = stats.logrank(x, y)
                tests.append(dict(system=s, burst=b, test=f"logrank_{o}",
                                  stat_b=km_median(d1[tcol].values, d1.success.values),
                                  stat_0=km_median(d0[tcol].values, d0.success.values),
                                  p=r.pvalue, cliffs_delta=np.nan))
    S = pd.DataFrame(summ)
    T = pd.DataFrame(tests)
    T["p_holm"] = ar.holm(T.p.values)
    write(S, "summary_I2_latency.csv")
    write(T, "summary_I2_latency_tests.csv")
    return S, T


# --------------------------------------------------------------------------
# Step 2: I2diag counters
CLS = {0: "eb", 1: "keepalive", 2: "uc", 3: "bc"}


def diag_run(run):
    path = os.path.join(RUNS, "I2diag", run, "COOJA.testlog")
    tags = {}
    qp = defaultdict(dict)       # (node, tag) -> kv
    qpc = defaultdict(dict)      # (node, tag, cls) -> kv
    bst = defaultdict(dict)      # (node, tag, side) -> kv
    bsk, nak, lowpan = [], [], defaultdict(int)
    tsd = []
    for t, nid, p, kv in lines(path, ("PQCW_QPC", "PQCW_QP ", "PQCW_BST", "PQCW_BSK",
                                      "PQCW_NAK", "PQCW_NET", "PQCW_TSD",
                                      "[WARN: 6LoWPAN   ] output: dropping packet")):
        if p == "PQCW_NET":
            tags.setdefault(kv["tag"], t)
        elif p == "PQCW_QP ":
            qp[(nid, kv["tag"])] = kv
        elif p == "PQCW_QPC":
            qpc[(nid, kv["tag"], int(kv["cls"]))] = kv
        elif p == "PQCW_BST":
            bst[(nid, kv["tag"], kv["side"])] = kv
        elif p == "PQCW_BSK":
            bsk.append((t, nid, kv["side"], int(kv["asn"])))
        elif p == "PQCW_NAK":
            nak.append((t, nid, int(kv["dst"]), int(kv["cls"]), int(kv["asn"])))
        elif p == "PQCW_TSD":
            tsd.append((t, nid, int(kv.get("sync_age", 0)), int(kv.get("gq", 0)),
                        int(kv.get("qfree", 0)), int(kv.get("ebq", -1))))
        else:
            lowpan[(t, nid)] += 1
    return tags, qp, qpc, bst, bsk, nak, lowpan, tsd


def diag():
    import glob
    N = pd.read_csv(os.path.join(OUT, "I2_nodes.csv"))
    depth = {(int(r.seed), int(r.node)): int(r.depth)
             for _, r in N[(N.system == "kem_auth_pqfrag") & (N.burst == 0)].iterrows()}
    rows, runs = [], []
    for d in sorted(glob.glob(os.path.join(RUNS, "I2diag", "*"))):
        run = os.path.basename(d)
        m = re.search(r"_b(\d)_s(\d+)$", run)
        b, seed = int(m.group(1)), int(m.group(2))
        tags, qp, qpc, bst, bsk, nak, lowpan, tsd = diag_run(run)
        ts, tx = tags.get("s"), tags.get("x")
        storm_s = (tx - ts) / 1e6
        # BURST-slot replacements of own Rx cells (both sides) during the storm, by (node, asn).
        skipped = {(nid, asn) for t, nid, side, asn in bsk if ts <= t <= tx}
        nak_storm = [x for x in nak if ts <= x[0] <= tx]
        nak_uc = [x for x in nak_storm if x[3] == 2]
        hit = sum(1 for t, nid, dst, c, asn in nak_storm if (dst, asn) in skipped)
        hit_uc = sum(1 for t, nid, dst, c, asn in nak_uc if (dst, asn) in skipped)
        lp = sum(v for (t, nid), v in lowpan.items() if ts <= t <= tx)
        for nid in sorted({k[0] for k in qp}):
            a, z = qp.get((nid, "s")), qp.get((nid, "x"))
            if a is None or z is None:
                continue
            dl = lambda k: int(z[k]) - int(a[k])  # noqa: E731
            smp = dl("samples")
            row = dict(run=run, burst=b, seed=seed, node=nid,
                       depth=0 if nid == 1 else depth.get((seed, nid), -1),
                       gq_mean=dl("gq_sum") / smp if smp else np.nan,
                       qfree_mean=dl("qfree_sum") / smp if smp else np.nan,
                       gq_peak=int(z["gq_peak"]), qfree_min=int(z["qfree_min"]),
                       ts_change=dl("ts_change"), ts_loss=dl("ts_loss"),
                       uc_noack=dl("uc_noack"),
                       lowpan_drop=sum(v for (t, n2), v in lowpan.items()
                                       if n2 == nid and ts <= t <= tx))
            for c, name in CLS.items():
                ca, cz = qpc.get((nid, "s", c)), qpc.get((nid, "x", c))
                if ca is None or cz is None:
                    continue
                for k in ("add", "add_fail", "done", "done_ok", "delay_sum_ms", "att"):
                    row[f"{name}_{k}"] = int(cz[k]) - int(ca[k])
                row[f"{name}_delay_max_ms"] = int(cz["delay_max_ms"])  # cumulative max
            for side in ("tx", "rx"):
                ba, bz = bst.get((nid, "s", side)), bst.get((nid, "x", side))
                row[f"burst_{side}_slots"] = (int(bz["slots"]) - int(ba["slots"])
                                              if ba and bz else 0)
            st = [x for x in tsd if x[1] == nid and ts <= x[0] <= tx]
            row["sync_age_max_s"] = max((x[2] for x in st), default=np.nan)
            row["sync_age_mean_s"] = np.mean([x[2] for x in st]) if st else np.nan
            row["ebq_max"] = max((x[5] for x in st), default=np.nan)
            row["frames_per_uc_sf"] = (row.get("uc_att", 0) + row.get("keepalive_att", 0)) \
                / (storm_s * 1000 / (17 * 10.0))
            rows.append(row)
        runs.append(dict(run=run, burst=b, seed=seed, storm_s=storm_s,
                         bsk_rx_cell_storm=len(skipped), nak_storm=len(nak_storm),
                         nak_uc_storm=len(nak_uc), nak_on_skipped_cell=hit,
                         nak_uc_on_skipped_cell=hit_uc, lowpan_drop_storm=lp))
    D = pd.DataFrame(rows)
    R = pd.DataFrame(runs)
    write(D, "I2diag_nodes.csv")
    write(R, "I2diag_runs.csv")
    # Node groups: root, depth-1 relays, deeper sensors; means over nodes and seeds.
    D["group"] = D.depth.map(lambda x: "root" if x == 0 else "hop1" if x == 1 else "deeper")
    for c in ("keepalive", "eb", "uc"):
        D[f"{c}_delay_mean_ms"] = D[f"{c}_delay_sum_ms"] / D[f"{c}_done"].replace(0, np.nan)
    D["uc_noack_ratio"] = D.uc_noack / D.uc_att.replace(0, np.nan)
    cols = ["gq_mean", "gq_peak", "qfree_mean", "qfree_min", "uc_add_fail", "eb_add_fail",
            "keepalive_add_fail", "bc_add_fail", "lowpan_drop", "ts_change", "ts_loss",
            "sync_age_mean_s", "sync_age_max_s", "keepalive_done", "keepalive_delay_mean_ms",
            "keepalive_delay_max_ms", "eb_done", "eb_delay_mean_ms", "eb_delay_max_ms",
            "uc_delay_mean_ms", "uc_delay_max_ms", "uc_att", "uc_noack", "uc_noack_ratio",
            "frames_per_uc_sf", "burst_tx_slots", "burst_rx_slots"]
    G = D.groupby(["group", "burst"])[cols].mean().reset_index()
    write(G, "summary_I2diag.csv")
    return D, R


def identity():
    """Handshake records of the diagnosis runs vs. the I2 runs of the same seed."""
    import glob
    out = []
    for d in sorted(glob.glob(os.path.join(RUNS, "I2diag", "*"))):
        run = os.path.basename(d)
        ref = os.path.join(RUNS, "I2", run, "COOJA.testlog")
        a = iso.logs_md5(os.path.join(d, "COOJA.testlog"), "PQCW_HS")
        b = iso.logs_md5(ref, "PQCW_HS") if os.path.exists(ref) else None
        out.append(dict(run=run, identical=int(a == b)))
    return pd.DataFrame(out)


def main():
    pd.set_option("display.width", 250)
    pd.set_option("display.max_columns", 60)
    what = sys.argv[1:] or ["lat"]
    if "lat" in what:
        S, T = latency()
        print(S.round(1).to_string())
        print(T.to_string(float_format=lambda v: f"{v:.4g}"))
    if "diag" in what:
        D, R = diag()
        print(R.to_string())
        print(identity().to_string())


if __name__ == "__main__":
    main()
