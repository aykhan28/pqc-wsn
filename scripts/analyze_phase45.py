#!/usr/bin/env python3
"""Phase 4.5 analysis: 5-hop root cause (Experiment D), loss sweep (E),
20-node mesh with background traffic (F) and Cortex-M4 footprint figures.

Input : logs/runs/Ddiag, logs/runs/F (raw Cooja logs, parsed here into CSV)
        experiments/results/{A,D,E,Areg}_handshakes.csv (run_experiments.py parse)
        experiments/results/m4_*.csv (scripts/m4_footprint.py)
Output: experiments/results/D_diag.csv, D_srh_budget.csv, summary_D.csv,
        summary_D_vs_pqfrag.csv, summary_E.csv, F_nodes.csv, F_runs.csv,
        summary_F.csv, summary_regression.csv
        figures/fig6_loss_sweep, fig7_mesh_20node, fig8_cortex_m4_footprint
        (.png at 300 dpi and .pdf)
"""
import collections
import math
import os
import re
import sys

import numpy as np
import pandas as pd
from scipy import stats

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import analyze_results as ar  # noqa: E402
from analyze_results import (COLOR, HATCH, LABEL, MARK, TEXT, TEXT2, boot_ci, holm,  # noqa: E402
                             plt, save, style, sys_legend, wilson)
from gen_csc import MESH20, R_TX  # noqa: E402

RES = ar.RES
RUNS = os.path.join(ROOT, "logs", "runs")
F_SYSTEMS = ["baseline_sig", "kem_auth_pqfrag", "full_adaptive"]


def p95(x):
    x = np.asarray(x, float)
    x = x[~np.isnan(x)]
    return float(np.percentile(x, 95)) if len(x) else np.nan


def write(df, name):
    df.to_csv(os.path.join(RES, name), index=False)


# --------------------------------------------------------------------------
# Experiment D: root cause of the 5-hop collapse
# --------------------------------------------------------------------------
def srh_len(hops, cmpri):
    """RPL-Lite source routing header bytes to a node `hops` away."""
    e = 8 + max(0, hops - 1) * (16 - cmpri)
    return e + (-e) % 8


def srh_budget():
    rows = []
    for h in range(1, 13):
        for c in (9, 8):
            ext = srh_len(h, c)
            rows.append(dict(hops=h, cmpri=c, srh_bytes=ext, max_udp_payload=1280 - 48 - ext,
                             fits_1200=int(1200 + 48 + ext <= 1280),
                             fits_1152=int(1152 + 48 + ext <= 1280)))
    df = pd.DataFrame(rows)
    write(df, "D_srh_budget.csv")
    return df


def parse_diag():
    """Per-run drop-reason counters of the verbose 5-hop diagnosis runs."""
    base = os.path.join(RUNS, "Ddiag")
    rows = []
    for name in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        log = os.path.join(base, name, "COOJA.testlog")
        if not os.path.exists(log):
            continue
        c = collections.Counter()
        srh_ext, diag, tm, status = collections.Counter(), {}, {}, "NONE"
        for line in open(log, errors="replace"):
            parts = line.rstrip("\n").split(":", 2)
            if len(parts) < 3 or not parts[1].isdigit():
                continue
            nid, msg = int(parts[1]), parts[2]
            if "impossible to add source routing header" in msg:
                c["srh_insert_fail"] += 1
            m = re.search(r"SRH path len: (\d+).*ext len (\d+)", msg)
            if m and m.group(1) == "4":
                srh_ext[int(m.group(2))] += 1
            for key, pat in (("qbuf_alloc_fail", "could not allocate queuebuf"),
                             ("qbuf_not_enough", "not enough free bufs"),
                             ("reass_fail", "reassembly: failed"),
                             ("reass_ctx_missing", "reassembly context not found"),
                             ("frag_tx_error", "error in fragment tx"),
                             ("too_large", "Packet too large")):
                if pat in msg:
                    c[key] += 1
            if msg.startswith("PQCW_DIAG") and "tag=e0" in msg:
                diag[nid] = dict(re.findall(r"(\w+)=(\d+)", msg))
            if msg.startswith("PQCW_TM") and "tag=e0" in msg:
                tm[nid] = dict(re.findall(r"(\w+)=(\d+)", msg))
            if msg.startswith("PQCW_HS") and nid == 6:
                status = re.search(r"status=(\w+)", msg).group(1)
        system = "baseline_sig" if "baseline_sig" in name else "kem_auth_raw"
        mac = "tsch" if "_tsch_" in name else "csma"
        seed = int(name.rsplit("_s", 1)[1])
        root, ini = diag.get(1, {}), tm.get(6, {})
        rows.append(dict(run=name, system=system, mac=mac, seed=seed, status_initiator=status,
                         srh_ext_5hop=",".join(str(k) for k in sorted(srh_ext)),
                         srh_insert_fail=c["srh_insert_fail"],
                         qbuf_alloc_fail=c["qbuf_alloc_fail"], qbuf_not_enough=c["qbuf_not_enough"],
                         reass_fail=c["reass_fail"], reass_ctx_missing=c["reass_ctx_missing"],
                         frag_tx_error=c["frag_tx_error"], too_large=c["too_large"],
                         root_udp_sent=int(root.get("udp_sent", -1)),
                         root_ip_drop=int(root.get("ip_drop", -1)),
                         root_qbuf_free=int(root.get("qbuf_free", -1)),
                         initiator_app_rx_dgrams=int(ini.get("app_rx_dgrams", -1)),
                         root_app_tx_bytes=int(tm.get(1, {}).get("app_tx_bytes", -1)),
                         initiator_app_rx_bytes=int(ini.get("app_rx_bytes", -1))))
    df = pd.DataFrame(rows)
    if len(df):
        df["missing_dgrams"] = df.root_udp_sent - df.initiator_app_rx_dgrams
        df["missing_bytes"] = df.root_app_tx_bytes - df.initiator_app_rx_bytes
        write(df, "D_diag.csv")
    return df


def hs_summary(d, keys):
    rows = []
    for k, g in d.groupby(keys):
        n, ok = len(g), int(g.success.sum())
        s = g[g.success == 1]
        lo, hi = wilson(ok, n)
        rows.append(dict(zip(keys, k if isinstance(k, tuple) else (k,)), n=n, ok=ok,
                         hsr=100 * ok / n, hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi,
                         lat_med_ms=s.lat_ms.median(), lat_p95_ms=p95(s.lat_ms),
                         e_total_mj=s.e_total_mj.mean(), e_total_mj_med=s.e_total_mj.median(),
                         e_radio_mj=s.e_radio_mj.mean(), e_crypto_mj=s.e_crypto_mj.mean(),
                         nack_mean=s.nack.mean(), frames_tx=s.frames_tx_net.mean()))
    return pd.DataFrame(rows)


def exp_d():
    D, D2, A = ar.load("D"), ar.load("D2"), ar.load("A")
    if D is None:
        return None, None
    DD = pd.concat([D, D2]) if D2 is not None else D
    SD = hs_summary(DD, ["scen", "system", "mac", "hops", "prr"])
    write(SD, "summary_D.csv")
    # Correctly configured standard-6LoWPAN baselines vs PQ-Frag (c) of
    # Experiment A (same seeds, same channel): d1152 = MTU-safe datagrams with
    # 24 queue buffers; s448 = buffer-aware datagrams with stock 8 buffers.
    rows = []
    cells = [("d1152", 5, 1.0), ("d1152", 5, 0.85), ("s448", 1, 1.0), ("s448", 5, 0.85)]
    for scen, hops, prr in cells:
        for mac in ("csma", "tsch"):
            c = A[(A.hops == hops) & (A.mac == mac) & (A.prr == prr) &
                  (A.system == "kem_auth_pqfrag")]
            c = c[c.success == 1]
            for base in ("baseline_sig", "kem_auth_raw"):
                b = DD[(DD.scen == scen) & (DD.hops == hops) & (DD.mac == mac) &
                       (DD.prr == prr) & (DD.system == base)]
                bs = b[b.success == 1]
                for metric in ("lat_ms", "e_total_mj", "frames_tx_net"):
                    if len(bs) < 2 or len(c) < 2:
                        continue
                    u = stats.mannwhitneyu(c[metric], bs[metric], alternative="two-sided")
                    rows.append(dict(variant=scen, hops=hops, mac=mac, prr=prr, baseline=base,
                                     metric=metric,
                                     n_base=len(b), hsr_base=100 * bs.shape[0] / len(b),
                                     n_pqfrag=len(c), base_median=bs[metric].median(),
                                     pqfrag_median=c[metric].median(),
                                     base_p95=p95(bs[metric]), pqfrag_p95=p95(c[metric]),
                                     base_mean=bs[metric].mean(), pqfrag_mean=c[metric].mean(),
                                     change_median_pct=100 * (c[metric].median() /
                                                              bs[metric].median() - 1),
                                     change_p95_pct=100 * (p95(c[metric]) / p95(bs[metric]) - 1),
                                     change_mean_pct=100 * (c[metric].mean() /
                                                            bs[metric].mean() - 1),
                                     p=u.pvalue, cliffs_delta=ar.cliffs_delta(c[metric],
                                                                             bs[metric])))
    V = pd.DataFrame(rows)
    if len(V):
        V["p_holm"] = holm(V.p.values)
        write(V, "summary_D_vs_pqfrag.csv")
    return SD, V


# --------------------------------------------------------------------------
# Regression: Phase 4.5 firmware vs Phase 4 firmware on Experiment A cells
# --------------------------------------------------------------------------
def regression():
    R, A = ar.load("Areg"), ar.load("A")
    if R is None:
        return None
    key = ["system", "mac", "hops", "prr", "seed"]
    m = R.merge(A, on=key, suffixes=("_new", "_p4"))
    rows = []
    for (s, mac, h), g in m.groupby(["system", "mac", "hops"]):
        rows.append(dict(system=s, mac=mac, hops=h, n=len(g),
                         success_equal=int((g.success_new == g.success_p4).all()),
                         lat_identical=int((g.lat_ms_new == g.lat_ms_p4).sum()),
                         frames_identical=int((g.frames_tx_net_new == g.frames_tx_net_p4).sum()),
                         lat_max_abs_diff_ms=float((g.lat_ms_new - g.lat_ms_p4).abs().max())))
    df = pd.DataFrame(rows)
    write(df, "summary_regression.csv")
    return df


# --------------------------------------------------------------------------
# Experiment E: loss sweep
# --------------------------------------------------------------------------
def exp_e():
    E = ar.load("E")
    if E is None:
        return None
    SE = hs_summary(E, ["mac", "prr", "system"])
    write(SE, "summary_E.csv")
    return SE


def fig6(SE):
    fig, axes = plt.subplots(2, 2, figsize=(7.2, 4.8), sharex=True)
    off = {s: (i - 1.5) * 0.45 for i, s in enumerate(ar.SYSTEMS)}
    for col, mac in enumerate(("csma", "tsch")):
        g = SE[SE.mac == mac]
        for s in ar.SYSTEMS:
            r = g[g.system == s].sort_values("prr")
            x = 100 * r.prr + off[s]
            ax = axes[0, col]
            ax.errorbar(x, r.hsr, yerr=[(r.hsr - r.hsr_ci_lo).clip(lower=0),
                                        (r.hsr_ci_hi - r.hsr).clip(lower=0)],
                        marker=MARK[s], color=COLOR[s], ms=4, lw=1.5, elinewidth=0.7,
                        capsize=1.5)
            ok = r[r.ok > 0]
            ax = axes[1, col]
            ax.plot(100 * ok.prr + off[s], ok.lat_med_ms / 1000, marker=MARK[s], color=COLOR[s],
                    ms=4, lw=1.5)
            ax.plot(100 * ok.prr + off[s], ok.lat_p95_ms / 1000, color=COLOR[s], lw=1, ls="--")
        axes[0, col].set_title(f"{mac.upper()}, 3 hops")
        axes[0, col].set_ylim(0, 105)
        axes[1, col].set_yscale("log")
        axes[1, col].yaxis.set_major_formatter(ar.matplotlib.ticker.FuncFormatter(
            lambda v, _: f"{v:g}"))
        axes[1, col].yaxis.set_minor_formatter(ar.matplotlib.ticker.NullFormatter())
        axes[1, col].set_xlabel("Per-link PRR (%)")
        axes[1, col].set_xticks([70, 75, 80, 85, 90, 95, 100])
    axes[1, 0].set_yticks([2, 3, 5, 10, 20])
    axes[1, 1].set_yticks([10, 20, 50, 100, 200, 400])
    axes[0, 0].set_ylabel("Handshake success rate (%)\n(95 % Wilson CI, n = 10)")
    axes[1, 0].set_ylabel("Latency (s, log scale)\nsolid: median, dashed: p95")
    sys_legend(fig, y=1.04)
    fig.tight_layout()
    save(fig, "fig6_loss_sweep")


# --------------------------------------------------------------------------
# Experiment F: 20-node mesh
# --------------------------------------------------------------------------
def mesh_depth(r=R_TX):
    d = [None] * len(MESH20)
    d[0] = 0
    q = collections.deque([0])
    while q:
        u = q.popleft()
        for v in range(len(MESH20)):
            if d[v] is None and math.dist(MESH20[u], MESH20[v]) <= r:
                d[v] = d[u] + 1
                q.append(v)
    return {i + 1: x for i, x in enumerate(d)}


TM_F = ["e_tx_us", "bytes_rx", "frames_rx", "crypto_cycles", "frames_tx", "bytes_tx"]


def parse_mesh(exp="F"):
    """Per-node and per-run mesh results of experiment F (or H, Phase 4.6:
    adds the RPL parent-switch, TSCH-leave and admission counters)."""
    base = os.path.join(RUNS, exp)
    depth = mesh_depth()
    systems = sorted(F_SYSTEMS + ["full_adaptive_adm"], key=len, reverse=True)
    node_rows, run_rows = [], []
    for name in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        log = os.path.join(base, name, "COOJA.testlog")
        res = os.path.join(base, name, "result.txt")
        if not os.path.exists(log) or not os.path.exists(res):
            continue
        scen, rest = name.split("_", 1)
        system = next(s for s in systems if rest.startswith(s))
        mac = "tsch" if "_tsch_" in name else "csma"
        seed = int(name.rsplit("_s", 1)[1])
        ph, tx, rx, tm, hs_i, hs_r, ready, resp = {}, {}, set(), {}, {}, {}, {}, {}
        netc = {}
        for line in open(log, errors="replace"):
            p = line.rstrip("\n").split(":", 2)
            if len(p) < 3 or not p[0].isdigit():
                continue
            t, nid, msg = int(p[0]), int(p[1]), p[2]
            kv = dict(re.findall(r"(\w+)=([\w.-]+)", msg))
            if msg.startswith("PQCW_PHASE"):
                ph[kv["tag"]] = t
            elif msg.startswith("PQCW_DTX"):
                tx[(nid, int(kv["seq"]))] = t
            elif msg.startswith("PQCW_DRX"):
                rx.add((int(kv["src"]), int(kv["seq"])))
            elif msg.startswith("PQCW_TM"):
                tm[(nid, kv["tag"])] = {k: int(kv[k]) for k in TM_F} | {"t": t}
            elif msg.startswith("PQCW_HS") and kv.get("role") == "I":
                hs_i[nid] = kv
            elif msg.startswith("PQCW_HS") and kv.get("role") == "R":
                hs_r.setdefault(kv["sid"], []).append(kv)
            elif msg.startswith("PQCW_READY"):
                ready[nid] = int(kv.get("rank", 0))
            elif msg.startswith("PQCW_RESP") and kv.get("tag") == "x":
                resp = kv
            elif msg.startswith("PQCW_NET"):
                netc[(nid, kv["tag"])] = {k: int(kv[k]) for k in
                                         ("psw", "tsch_leave", "adm_defer", "adm_forced",
                                          "adm_defer_s")}
            elif msg.startswith("PQCW_ADM"):
                pass
        if not all(k in ph for k in "wsxz"):
            continue
        n_nodes = len(MESH20)

        def pdr(a, b, nodes=None):
            k = [x for x, t in tx.items() if a <= t < b and (nodes is None or x[0] in nodes)]
            return len(k), sum(1 for x in k if x in rx)

        # Network energy during the storm (s -> x), background-corrected per node
        # with its own rate over the warm-up window (w -> s).
        e_net = e_raw = 0.0
        per_node = {}
        for n in range(1, n_nodes + 1):
            if not all((n, t) in tm for t in "wsx"):
                continue
            w, s, x = tm[(n, "w")], tm[(n, "s")], tm[(n, "x")]
            dur, span = x["t"] - s["t"], s["t"] - w["t"]

            def energy(dd):
                return (dd["e_tx_us"] * ar.P_TX_MW / 1e6 +
                        (dd["bytes_rx"] + ar.PHY_OVERHEAD * dd["frames_rx"]) * ar.US_PER_BYTE *
                        ar.P_RX_MW / 1e6 + dd["crypto_cycles"] / ar.F_CPU * ar.P_CPU_MW)
            raw = {k: x[k] - s[k] for k in TM_F}
            bg = {k: (s[k] - w[k]) / span * dur if k != "crypto_cycles" else 0 for k in TM_F}
            net = {k: max(0.0, raw[k] - bg[k]) for k in TM_F}
            per_node[n] = energy(net)
            e_net += energy(net)
            e_raw += energy(raw)
        ok_i = 0
        for n in range(2, n_nodes + 1):
            kv = hs_i.get(n, {})
            kr = (hs_r.get(kv.get("sid")) or [{}])[-1] if kv else {}
            succ = int(kv.get("status") == "OK" and kr.get("status") == "OK")
            ok_i += succ
            extra = {}
            if exp != "F":
                for f in ("psw", "tsch_leave", "adm_defer", "adm_forced", "adm_defer_s"):
                    for a, b, lab in (("s", "x", "storm"), ("x", "z", "cool"), ("w", "s", "warm")):
                        if (n, a) in netc and (n, b) in netc:
                            extra[f"{f}_{lab}"] = netc[(n, b)][f] - netc[(n, a)][f]
            node_rows.append(dict(**extra, run=name, scen=scen, system=system, mac=mac, seed=seed,
                                  node=n,
                                  depth=depth[n], rank=ready.get(n, ""),
                                  status_i=kv.get("status", "NONE"),
                                  status_r=kr.get("status", "NONE"), success=succ,
                                  lat_ms=float(kv["lat_ms"]) if succ else np.nan,
                                  restarts=int(kv.get("restarts", 0)) if kv else np.nan,
                                  nack=(int(kv.get("nack_tx", 0)) + int(kr.get("nack_tx", 0)))
                                  if succ else np.nan,
                                  e_storm_net_mj=per_node.get(n, np.nan)))
        n_w, r_w = pdr(ph["w"], ph["s"])
        n_s, r_s = pdr(ph["s"], ph["x"])
        n_c, r_c = pdr(ph["x"], ph["z"] - 15_000_000)
        deep = {n for n in range(2, n_nodes + 1) if depth[n] >= 3}
        n_sd, r_sd = pdr(ph["s"], ph["x"], deep)
        rextra = {}
        if exp != "F":
            for f in ("psw", "tsch_leave", "adm_defer", "adm_forced", "adm_defer_s"):
                for a, b, lab in (("s", "x", "storm"), ("x", "z", "cool"), ("w", "s", "warm")):
                    rextra[f"{f}_{lab}"] = sum(netc[(n, b)][f] - netc[(n, a)][f]
                                               for n in range(1, n_nodes + 1)
                                               if (n, a) in netc and (n, b) in netc)
        run_rows.append(dict(**rextra, run=name, scen=scen, system=system, mac=mac, seed=seed,
                             result=open(res).readline().strip(), sensors=n_nodes - 1,
                             joined=len(ready), hs_ok=ok_i, hsr=100 * ok_i / (n_nodes - 1),
                             storm_s=(ph["x"] - ph["s"]) / 1e6 - 10,
                             pdr_warm=100 * r_w / max(n_w, 1), pdr_storm=100 * r_s / max(n_s, 1),
                             pdr_cool=100 * r_c / max(n_c, 1),
                             pdr_storm_deep=100 * r_sd / max(n_sd, 1),
                             bg_sent_warm=n_w, bg_sent_storm=n_s, bg_sent_cool=n_c,
                             e_storm_net_mj=e_net, e_storm_raw_mj=e_raw,
                             e_per_node_net_mj=e_net / n_nodes,
                             e_per_node_raw_mj=e_raw / n_nodes,
                             e_root_net_mj=per_node.get(1, np.nan),
                             slot_full=int(resp.get("slot_full", 0)),
                             rl_drop=int(resp.get("rl_drop", 0))))
    N, R = pd.DataFrame(node_rows), pd.DataFrame(run_rows)
    if len(R):
        write(N, f"{exp}_nodes.csv")
        write(R, f"{exp}_runs.csv")
    return N, R


def exp_f(N, R):
    rows = []
    for (scen, mac, s), g in R.groupby(["scen", "mac", "system"]):
        nn = N[(N.scen == scen) & (N.mac == mac) & (N.system == s)]
        ok = int(nn.success.sum())
        lo, hi = wilson(ok, len(nn))
        lat = nn[nn.success == 1].lat_ms
        row = dict(scen=scen, mac=mac, system=s, runs=len(g), handshakes=len(nn), ok=ok,
                   hsr=100 * ok / len(nn), hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi,
                   hsr_run_mean=g.hsr.mean(), lat_med_ms=lat.median(), lat_p95_ms=p95(lat),
                   restarts_mean=nn.restarts.mean())
        for c in ("pdr_warm", "pdr_storm", "pdr_cool", "pdr_storm_deep", "e_per_node_net_mj",
                  "e_per_node_raw_mj", "e_root_net_mj", "storm_s", "slot_full"):
            row[c] = g[c].mean()
            lo_c, hi_c = boot_ci(g[c].values)
            row[c + "_ci_lo"], row[c + "_ci_hi"] = lo_c, hi_c
        for dd in range(1, 6):
            x = nn[nn.depth == dd]
            row[f"hsr_depth{dd}"] = 100 * x.success.mean() if len(x) else np.nan
        rows.append(row)
    SF = pd.DataFrame(rows)
    # Pairwise per-run HSR and storm-PDR tests (Mann-Whitney U, Holm).
    tests = []
    for (scen, mac), g in R.groupby(["scen", "mac"]):
        for a, b in (("kem_auth_pqfrag", "baseline_sig"), ("full_adaptive", "baseline_sig"),
                     ("full_adaptive", "kem_auth_pqfrag")):
            for m in ("hsr", "pdr_storm", "e_per_node_net_mj"):
                x, y = g[g.system == a][m], g[g.system == b][m]
                if len(x) < 2 or len(y) < 2:
                    continue
                u = stats.mannwhitneyu(x, y, alternative="two-sided")
                tests.append(dict(scen=scen, mac=mac, a=a, b=b, metric=m, mean_a=x.mean(),
                                  mean_b=y.mean(), p=u.pvalue,
                                  cliffs_delta=ar.cliffs_delta(x, y)))
    T = pd.DataFrame(tests)
    if len(T):
        T["p_holm"] = holm(T.p.values)
        write(T, "summary_F_tests.csv")
    write(SF, "summary_F.csv")
    return SF


def fig7(SF):
    combos = [(m, sc) for m in ("csma", "tsch") for sc in ("storm", "stagger")
              if len(SF[(SF.mac == m) & (SF.scen == sc)])]
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.9))
    w = 0.26
    for i, s in enumerate(F_SYSTEMS):
        hs, lo, hi, pw, ps, pc, plo, phi = [], [], [], [], [], [], [], []
        for mac, sc in combos:
            r = SF[(SF.mac == mac) & (SF.scen == sc) & (SF.system == s)].iloc[0]
            hs.append(r.hsr)
            lo.append(r.hsr - r.hsr_ci_lo)
            hi.append(r.hsr_ci_hi - r.hsr)
            pw.append(r.pdr_warm)
            ps.append(r.pdr_storm)
            plo.append(r.pdr_storm - r.pdr_storm_ci_lo)
            phi.append(r.pdr_storm_ci_hi - r.pdr_storm)
            pc.append(r.pdr_cool)
        x = np.arange(len(combos)) + (i - 1) * w
        axes[0].bar(x, hs, w * 0.9, color=COLOR[s], hatch=HATCH[s], ec="white", lw=0)
        axes[0].errorbar(x, hs, yerr=[lo, hi], fmt="none", ecolor=TEXT, elinewidth=0.8,
                         capsize=1.5)
        axes[1].bar(x, ps, w * 0.9, color=COLOR[s], hatch=HATCH[s], ec="white", lw=0)
        axes[1].errorbar(x, ps, yerr=[plo, phi], fmt="none", ecolor=TEXT, elinewidth=0.8,
                         capsize=1.5)
        axes[1].scatter(x, pw, marker="_", s=60, color=TEXT, zorder=3,
                        label="warm-up (before re-keying)" if i == 0 else None)
        axes[1].scatter(x, pc, marker="o", s=10, color=TEXT2, zorder=3,
                        label="cool-down (after re-keying)" if i == 0 else None)
    labels = [f"{m.upper()}\n{sc}" for m, sc in combos]
    for ax in axes:
        ax.set_xticks(range(len(combos)), labels)
        ax.set_ylim(0, 105)
    axes[0].set_ylabel("Network-wide HSR (%)\n(19 initiators x seeds, Wilson CI)")
    axes[1].set_ylabel("Background UDP PDR (%)\nbars: during re-keying (bootstrap CI)")
    axes[1].legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=2, fontsize=7,
                   frameon=False)
    sys_legend(fig, systems=F_SYSTEMS, y=1.06)
    fig.tight_layout()
    save(fig, "fig7_mesh_20node")


# --------------------------------------------------------------------------
# Cortex-M4 footprint figure
# --------------------------------------------------------------------------
def fig8():
    S = pd.read_csv(os.path.join(RES, "m4_systems.csv"))
    C = pd.read_csv(os.path.join(RES, "m4_components.csv")).set_index("component")
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.0))
    systems = list(dict.fromkeys(S.system))
    short = [s.split(" ")[0] for s in systems]
    x = np.arange(len(systems))
    w = 0.38
    for j, (be, col) in enumerate((("clean", "#9aa7b4"), ("m4fstack", "#257de0"))):
        g = S[S.backend == be].set_index("system").loc[systems]
        xo = x + (j - 0.5) * w
        axes[0].bar(xo, g.flash / 1024, w * 0.9, color=col, label=f"PQClean {be}"
                    if be == "clean" else "pqm4 m4fstack")
        axes[1].bar(xo, g.static_ram / 1024, w * 0.9, color=col, alpha=0.45)
        axes[1].bar(xo, g.peak_stack / 1024, w * 0.9, bottom=g.static_ram / 1024, color=col)
        for xi, v in zip(xo, (g.static_ram + g.peak_stack) / 1024):
            axes[1].text(xi, v + 1, f"{v:.0f}", ha="center", va="bottom", fontsize=6.5,
                         color=TEXT2)
        for xi, v in zip(xo, g.flash / 1024):
            axes[0].text(xi, v + 1, f"{v:.0f}", ha="center", va="bottom", fontsize=6.5,
                         color=TEXT2)
    axes[1].axhline(80, color="#e05a5a", lw=1, ls="--")
    axes[1].text(len(systems) - 0.5, 81.5, "CC2652R RAM (80 KB)", ha="right", fontsize=6.5,
                 color="#e05a5a")
    for ax in axes:
        ax.set_xticks(x, short)
    axes[0].set_ylabel("Flash (KB): .text + .rodata + .data")
    axes[1].set_ylabel("RAM (KB): static (light) + peak stack")
    h, lab = axes[0].get_legend_handles_labels()
    fig.legend(h, lab, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.07))
    axes[0].set_ylim(0, max(S.flash) / 1024 * 1.12)
    axes[0].set_title("Code size, Cortex-M4 -Os")
    axes[1].set_title("RAM incl. worst-case stack")
    del C
    fig.tight_layout()
    save(fig, "fig8_cortex_m4_footprint")


def main():
    style()
    srh_budget()
    diag = parse_diag()
    print(f"D diag runs: {len(diag)}")
    SD, V = exp_d()
    reg = regression()
    if reg is not None:
        print(reg.to_string())
    SE = exp_e()
    if SE is not None and len(SE):
        fig6(SE)
    N, R = parse_mesh()
    if len(R):
        SF = exp_f(N, R)
        fig7(SF)
    if os.path.exists(os.path.join(RES, "m4_systems.csv")):
        fig8()
    print("done")


if __name__ == "__main__":
    main()
