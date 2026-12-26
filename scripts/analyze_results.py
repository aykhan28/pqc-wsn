#!/usr/bin/env python3
"""Phase 4 statistical analysis and publication figures.

Input : experiments/results/{A,B,C}_handshakes.csv (scripts/run_experiments.py parse)
        The RAW-transport systems (a) and (b) use the MTU-safe 1152-byte datagram
        (Phase 4.6 correction, docs/RESULTS.md Section 8): their Experiment A cells
        are taken from A1152_handshakes.csv (1 and 3 hops) and from the Experiment D
        scenario d1152 (5 hops); the Phase 4 1200-byte runs are not used.
Output: experiments/results/summary_cells.csv   per-cell descriptive statistics
        experiments/results/summary_stats.csv   hypothesis tests (Holm-corrected)
        experiments/results/summary_attack.csv  Experiment C attack outcomes
        experiments/results/summary_adaptive.csv Experiment C adaptive vs fixed
        experiments/results/summary_criteria.csv Phase 1 success criteria
        figures/fig1..fig5 (.png at 300 dpi and .pdf)

Energy model (per handshake, whole network, background-corrected):
  radio  = E_TX + E_RX
           E_TX = Energest TRANSMIT time x P_TX            (14.4 mW, nRF52840 0 dBm, 3 V)
           E_RX = received MAC bytes + 8 B PHY/FCS overhead at 32 us/B x P_RX (13.8 mW)
           (Energest LISTEN includes idle listening of the always-on CSMA radio and is
           reported separately, not attributed to the handshake)
  crypto = pqm4 Cortex-M4 cycles (initiator + responder) / 64 MHz x (1 + eps) x P_CPU
           (10 mW), eps = 0 nominal, 0..0.20 flash wait-state band.
"""
import math
import os
import sys

import numpy as np
import pandas as pd
from scipy import stats

import matplotlib
import matplotlib.ticker
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RES = os.path.join(ROOT, "experiments", "results")
FIG = os.path.join(ROOT, "figures")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import frag_calc as fc  # noqa: E402

P_TX_MW, P_RX_MW, P_CPU_MW = 14.4, 13.8, 10.0
F_CPU = 64e6
EPS_MAX = 0.20
US_PER_BYTE = 32.0
PHY_OVERHEAD = 8  # SHR 5 + PHR 1 + FCS 2 (packetbuf_totlen excludes them)
N_BOOT = 10000
RNG = np.random.default_rng(20261221)

SYSTEMS = ["baseline_sig", "kem_auth_raw", "kem_auth_pqfrag", "full_adaptive"]
LABEL = {"baseline_sig": "(a) ML-KEM + ML-DSA", "kem_auth_raw": "(b) KEM-Auth",
         "kem_auth_pqfrag": "(c) KEM-Auth + PQ-Frag", "full_adaptive": "(d) Full adaptive"}
SHORT = {"baseline_sig": "a", "kem_auth_raw": "b", "kem_auth_pqfrag": "c", "full_adaptive": "d"}
# Validated categorical palette (dataviz default, light surface), fixed order.
COLOR = {"baseline_sig": "#257de0", "kem_auth_raw": "#f47230", "kem_auth_pqfrag": "#00b894",
         "full_adaptive": "#f2a600"}
HATCH = {"baseline_sig": "", "kem_auth_raw": "//", "kem_auth_pqfrag": "..", "full_adaptive": "xx"}
MARK = {"baseline_sig": "o", "kem_auth_raw": "s", "kem_auth_pqfrag": "^", "full_adaptive": "D"}
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"


# --------------------------------------------------------------------------
# Statistics helpers
# --------------------------------------------------------------------------
def boot_ci(x, fn=np.mean, n=N_BOOT):
    x = np.asarray(x, float)
    x = x[~np.isnan(x)]
    if len(x) < 2:
        return (np.nan, np.nan)
    idx = RNG.integers(0, len(x), (n, len(x)))
    v = np.apply_along_axis(fn, 1, x[idx])
    return tuple(np.percentile(v, [2.5, 97.5]))


def wilson(k, n, z=1.959964):
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def holm(p):
    p = np.asarray(p, float)
    order = np.argsort(p)
    m = len(p)
    adj = np.empty(m)
    run = 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * p[i]))
        adj[i] = run
    return adj


def cliffs_delta(x, y):
    x, y = np.asarray(x, float), np.asarray(y, float)
    gt = (x[:, None] > y[None, :]).sum()
    lt = (x[:, None] < y[None, :]).sum()
    return (gt - lt) / (len(x) * len(y))


# --------------------------------------------------------------------------
# Data
# --------------------------------------------------------------------------
def load(exp):
    p = os.path.join(RES, f"{exp}_handshakes.csv")
    if not os.path.exists(p):
        return None
    d = pd.read_csv(p)
    num = ["lat_ms", "cycles_i", "cycles_r", "nack", "frames_tx_net", "bytes_tx_net",
           "bytes_rx_net", "e_tx_us_net", "e_listen_us_net", "frames_tx_raw", "dur_ms"]
    for c in num:
        if c in d:
            d[c] = pd.to_numeric(d[c], errors="coerce")
    cyc = d["cycles_i"].fillna(0) + d["cycles_r"].fillna(0)
    d["e_tx_mj"] = d["e_tx_us_net"] * P_TX_MW / 1e6
    d["e_rx_mj"] = (d["bytes_rx_net"] + PHY_OVERHEAD * d["frames_rx_net"]) * US_PER_BYTE \
        * P_RX_MW / 1e6
    d["e_radio_mj"] = d["e_tx_mj"] + d["e_rx_mj"]
    d["e_listen_mj"] = d["e_listen_us_net"] * P_RX_MW / 1e6
    d["e_crypto_mj"] = cyc / F_CPU * P_CPU_MW
    d["e_crypto_hi_mj"] = d["e_crypto_mj"] * (1 + EPS_MAX)
    d["e_total_mj"] = d["e_radio_mj"] + d["e_crypto_mj"]
    d["e_total_hi_mj"] = d["e_radio_mj"] + d["e_crypto_hi_mj"]
    d["frames_per_hop"] = d["frames_tx_net"] / d["hops"]
    return d


METRICS = ["lat_ms", "frames_tx_net", "bytes_tx_net", "nack", "e_radio_mj", "e_crypto_mj",
           "e_total_mj", "e_total_hi_mj"]


def cell_stats(A):
    rows = []
    keys = ["mac", "hops", "prr", "system"]
    for k, g in A.groupby(keys):
        n = len(g)
        ok = g[g.success == 1]
        lo, hi = wilson(int(g.success.sum()), n)
        r = dict(zip(keys, k))
        r.update(n=n, hsr=g.success.mean() * 100, hsr_ci_lo=lo * 100, hsr_ci_hi=hi * 100,
                 n_ok=len(ok))
        for m in METRICS:
            x = ok[m].dropna().values
            if len(x) == 0:
                continue
            c = boot_ci(x)
            r.update({f"{m}_mean": x.mean(), f"{m}_median": np.median(x),
                      f"{m}_p50": np.percentile(x, 50), f"{m}_p95": np.percentile(x, 95),
                      f"{m}_ci_lo": c[0], f"{m}_ci_hi": c[1]})
        rows.append(r)
    return pd.DataFrame(rows)


# --------------------------------------------------------------------------
# Hypothesis tests
# --------------------------------------------------------------------------
def tests(A, C):
    rows = []
    comps = [("kem_auth_pqfrag", "baseline_sig"), ("kem_auth_pqfrag", "kem_auth_raw"),
             ("kem_auth_raw", "baseline_sig")]
    for (mac, hops, prr), g in A.groupby(["mac", "hops", "prr"]):
        for x_sys, y_sys in comps:
            gx, gy = g[g.system == x_sys], g[g.system == y_sys]
            # Handshake success: Fisher exact test on the 2x2 table.
            t = [[int(gx.success.sum()), int(len(gx) - gx.success.sum())],
                 [int(gy.success.sum()), int(len(gy) - gy.success.sum())]]
            p = stats.fisher_exact(t)[1] if len(gx) and len(gy) else np.nan
            rows.append(dict(comparison=f"{SHORT[x_sys]} vs {SHORT[y_sys]}", mac=mac, hops=hops,
                             prr=prr, metric="hsr", test="fisher_exact", n_x=len(gx), n_y=len(gy),
                             x=gx.success.mean() * 100, y=gy.success.mean() * 100,
                             rel_change_pct=np.nan, effect="risk_diff_pp",
                             effect_size=(gx.success.mean() - gy.success.mean()) * 100, p=p))
            for m in ("lat_ms", "bytes_tx_net", "frames_tx_net", "e_total_mj"):
                x = gx[gx.success == 1][m].dropna().values
                y = gy[gy.success == 1][m].dropna().values
                if len(x) < 3 or len(y) < 3:
                    continue
                p = stats.mannwhitneyu(x, y, alternative="two-sided").pvalue
                rows.append(dict(comparison=f"{SHORT[x_sys]} vs {SHORT[y_sys]}", mac=mac,
                                 hops=hops, prr=prr, metric=m, test="mann_whitney_u",
                                 n_x=len(x), n_y=len(y), x=np.median(x), y=np.median(y),
                                 rel_change_pct=(np.median(x) / np.median(y) - 1) * 100,
                                 effect="cliffs_delta", effect_size=cliffs_delta(x, y), p=p))
    # Adaptive vs fixed ML-KEM-1024: paired by seed and handshake index (Wilcoxon).
    if C is not None:
        ad = C[C.scen == "adapt"].set_index(["seed", "seq"])
        fx = C[C.scen == "fixed1024"].set_index(["seed", "seq"])
        for m in ("e_total_mj", "e_radio_mj", "e_crypto_mj", "lat_ms", "bytes_tx_net"):
            j = ad[[m, "success"]].add_suffix("_a").join(fx[[m, "success"]].add_suffix("_f")).dropna()
            j = j[(j.success_a == 1) & (j.success_f == 1)]
            # Only handshakes in which the controller actually lowered the level.
            lowered = C[(C.scen == "adapt") & (C.ctrl_level.astype(str) != "1024")]
            keys = set(zip(lowered.seed, lowered.seq))
            jl = j[[k in keys for k in j.index]]
            for sub, jj in (("all", j), ("lowered", jl)):
                if len(jj) < 6:
                    continue
                d = jj[f"{m}_a"] - jj[f"{m}_f"]
                p = stats.wilcoxon(jj[f"{m}_a"], jj[f"{m}_f"]).pvalue
                rows.append(dict(comparison=f"d adaptive vs fixed1024 ({sub})", mac="csma",
                                 hops=3, prr=np.nan, metric=m, test="wilcoxon_signed_rank",
                                 n_x=len(jj), n_y=len(jj), x=jj[f"{m}_a"].median(),
                                 y=jj[f"{m}_f"].median(),
                                 rel_change_pct=(jj[f"{m}_a"].sum() / jj[f"{m}_f"].sum() - 1) * 100,
                                 effect="rank_biserial",
                                 effect_size=rank_biserial(d.values), p=p))
    T = pd.DataFrame(rows)
    T["p_holm"] = holm(T.p.fillna(1.0).values)
    T["significant_0.05"] = T.p_holm < 0.05
    return T


def rank_biserial(d):
    d = d[d != 0]
    if len(d) == 0:
        return 0.0
    r = stats.rankdata(np.abs(d))
    return (r[d > 0].sum() - r[d < 0].sum()) / r.sum()


# --------------------------------------------------------------------------
# Figures
# --------------------------------------------------------------------------
def style():
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 8, "axes.titlesize": 9,
        "axes.labelsize": 8, "axes.edgecolor": TEXT2, "axes.labelcolor": TEXT,
        "xtick.color": TEXT2, "ytick.color": TEXT2, "text.color": TEXT,
        "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
        "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False,
        "lines.linewidth": 2, "savefig.dpi": 300, "pdf.fonttype": 42})


def save(fig, name):
    os.makedirs(FIG, exist_ok=True)
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(FIG, f"{name}.{ext}"), bbox_inches="tight", dpi=300)
    plt.close(fig)


def sys_legend(fig, systems=SYSTEMS, y=1.02):
    h = [plt.Rectangle((0, 0), 1, 1, fc=COLOR[s], hatch=HATCH[s], ec="white") for s in systems]
    fig.legend(h, [LABEL[s] for s in systems], loc="upper center", ncol=len(systems),
               bbox_to_anchor=(0.5, y), handlelength=1.6, columnspacing=1.2)


def fig1(S):
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.7), sharey=True)
    for ax, mac in zip(axes, ("csma", "tsch")):
        g = S[(S.mac == mac) & (S.prr == 0.85)]
        w = 0.19
        for i, s in enumerate(SYSTEMS):
            r = g[g.system == s].sort_values("hops")
            x = np.arange(len(r)) + (i - 1.5) * w
            ax.bar(x, r.hsr, w * 0.9, color=COLOR[s], hatch=HATCH[s], ec="white", lw=0)
            ax.errorbar(x, r.hsr, yerr=[(r.hsr - r.hsr_ci_lo).clip(lower=0),
                                        (r.hsr_ci_hi - r.hsr).clip(lower=0)], fmt="none",
                        ecolor=TEXT, elinewidth=0.8, capsize=1.5)
        ax.set_xticks(range(3), ["1 hop", "3 hops", "5 hops"])
        ax.set_title(f"{mac.upper()}, per-link PRR 0.85")
        ax.set_ylim(0, 105)
    axes[0].set_ylabel("Handshake success rate (%)\n(95 % Wilson CI, n = 20)")
    sys_legend(fig, y=1.08)
    fig.tight_layout()
    save(fig, "fig1_hsr_vs_hops")


def fig2(S):
    fig, axes = plt.subplots(2, 2, figsize=(7.2, 4.6), sharex=True)
    for col, mac in enumerate(("csma", "tsch")):
        for row, prr in enumerate((1.0, 0.85)):
            ax = axes[row, col]
            g = S[(S.mac == mac) & (S.prr == prr)]
            for i, s in enumerate(SYSTEMS):
                r = g[(g.system == s) & (g.n_ok > 0)].sort_values("hops")
                if r.empty:
                    continue
                x = r.hops.values + (i - 1.5) * 0.18
                ax.plot(x, r.lat_ms_p50 / 1000, MARK[s], color=COLOR[s], ms=5, mec="white",
                        mew=0.8)
                ax.vlines(x, r.lat_ms_p50 / 1000, r.lat_ms_p95 / 1000, color=COLOR[s], lw=2)
                ax.plot(x, r.lat_ms_p95 / 1000, "_", color=COLOR[s], ms=7, mew=2)
            ax.set_yscale("log")
            ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
            ax.yaxis.set_minor_formatter(matplotlib.ticker.FuncFormatter(
                lambda v, _: f"{v:g}" if str(int(v))[0] in "25" and v == int(v) else ""))
            ax.set_title(f"{mac.upper()}, PRR {prr:g}")
            ax.set_xticks([1, 3, 5])
            if col == 0:
                ax.set_ylabel("Handshake latency (s)\nmarker p50, bar to p95")
            if row == 1:
                ax.set_xlabel("Hops")
    h = [plt.Line2D([], [], marker=MARK[s], color=COLOR[s], ls="", ms=5) for s in SYSTEMS]
    fig.legend(h, [LABEL[s] for s in SYSTEMS], loc="upper center", ncol=4,
               bbox_to_anchor=(0.5, 1.04))
    fig.text(0.99, 0.005, "Successful handshakes only; missing marker = no success",
             ha="right", fontsize=6.5, color=TEXT2)
    fig.tight_layout()
    save(fig, "fig2_latency_comparison")


def fig3(A):
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.9), sharey=False)
    for ax, mac in zip(axes, ("csma", "tsch")):
        g = A[(A.mac == mac) & (A.hops == 3) & (A.prr == 0.85) & (A.success == 1)]
        x = np.arange(len(SYSTEMS))
        tx = [g[g.system == s].e_tx_mj.mean() for s in SYSTEMS]
        rx = [g[g.system == s].e_rx_mj.mean() for s in SYSTEMS]
        cr = [g[g.system == s].e_crypto_mj.mean() for s in SYSTEMS]
        crh = [g[g.system == s].e_crypto_hi_mj.mean() for s in SYSTEMS]
        tx, rx, cr, crh = (np.nan_to_num(np.array(v)) for v in (tx, rx, cr, crh))
        ax.bar(x, tx, 0.6, color="#1b64be", ec="white", lw=1, label="Radio TX")
        ax.bar(x, rx, 0.6, bottom=tx, color="#84b9f3", ec="white", lw=1, label="Radio RX")
        ax.bar(x, cr, 0.6, bottom=tx + rx, color="#f47230", ec="white", lw=1,
               label="CRYPTO (eps = 0)")
        ax.bar(x, crh - cr, 0.6, bottom=tx + rx + cr, color="none", ec="#f47230", hatch="////",
               lw=0.8, label="CRYPTO wait-state band (eps <= 0.20)")
        for i in range(len(SYSTEMS)):
            ax.text(x[i], tx[i] + rx[i] + crh[i] * 1.0 + 0.4, f"{tx[i] + rx[i] + cr[i]:.1f}",
                    ha="center", va="bottom", fontsize=7, color=TEXT)
        ax.set_xticks(x, [SHORT[s] for s in SYSTEMS])
        ax.set_title(f"{mac.upper()}, 3 hops, PRR 0.85")
        ax.set_ylabel("Energy per handshake, network (mJ)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=4, bbox_to_anchor=(0.5, 1.06))
    fig.text(0.01, -0.02, "a = ML-KEM + ML-DSA, b = KEM-Auth, c = KEM-Auth + PQ-Frag, "
             "d = full adaptive. Means over successful handshakes.", fontsize=6.5, color=TEXT2)
    fig.tight_layout()
    save(fig, "fig3_energy_breakdown")


def analytic_frames():
    """Per-hop 802.15.4 frames for one handshake at ML-KEM-512 (multi-hop headers)."""
    avail = fc.link_payload("long", "none")
    hc, hu = fc.HEADERS["multi-hop"]
    out = {}
    for proto, key in (("KEM+ML-DSA", "baseline_sig"), ("KEM-Auth", "kem_auth_raw")):
        msgs = [m for m in fc.messages(512) if m.protocol == proto and m.level == 512]
        p4 = sum(math.ceil(m.size / fc.PHY_PSDU_MAX) for m in msgs)
        raw = 0
        for m in msgs:
            n = math.ceil(m.size / 1146)  # PQ-Frag RAW: <= 1152-byte datagrams incl. 6-byte header
            base, extra = divmod(m.size, n)
            raw += sum(fc.frames_6lowpan_dgram(base + (i < extra) + fc.PQFRAG_HDR, avail, hc, hu)
                       for i in range(n))
        pq = sum(fc.frames_pqfrag(m.size, avail, hc)[0] for m in msgs)
        out[key] = dict(p4=p4, model_6lowpan=raw, model_pqfrag=pq)
    return out


def fig4(A):
    an = analytic_frames()
    g = A[(A.hops == 1) & (A.prr == 1.0) & (A.success == 1)]
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.8))
    ax = axes[0]
    cats = ["P4\nmodel", "Analytic\nmodel", "Measured\nCSMA", "Measured\nTSCH"]
    w = 0.2
    for i, s in enumerate(SYSTEMS):
        ref = "baseline_sig" if s == "baseline_sig" else "kem_auth_raw"
        model = an[ref]["model_pqfrag"] if s in ("kem_auth_pqfrag", "full_adaptive") \
            else an[ref]["model_6lowpan"]
        vals = [an[ref]["p4"], model,
                g[(g.system == s) & (g.mac == "csma")].frames_tx_net.mean(),
                g[(g.system == s) & (g.mac == "tsch")].frames_tx_net.mean()]
        x = np.arange(4) + (i - 1.5) * w
        ax.bar(x, vals, w * 0.9, color=COLOR[s], hatch=HATCH[s], ec="white", lw=0)
    ax.set_xticks(range(4), cats)
    ax.set_ylabel("802.15.4 frames per handshake (1 hop)")
    ax.set_title("Frames: models vs. measurement")
    ax = axes[1]
    for i, s in enumerate(SYSTEMS):
        r = A[(A.system == s) & (A.prr == 1.0) & (A.success == 1)].groupby("hops").bytes_tx_net
        m = r.mean() / 1000
        ax.plot(m.index, m.values, marker=MARK[s], color=COLOR[s], ms=5, mec="white", mew=0.8)
    ax.set_xticks([1, 3, 5])
    ax.set_xlabel("Hops")
    ax.set_ylabel("MAC bytes transmitted, network (kB)")
    ax.set_title("Bytes on air, PRR 1.0 (CSMA + TSCH)")
    sys_legend(fig, y=1.08)
    fig.text(0.01, -0.03, "P4 model: payload / 127 B (no headers). Analytic: scripts/frag_calc.py "
             "(multi-hop headers). ", fontsize=6.5, color=TEXT2)
    fig.text(0.01, -0.07, "Models at ML-KEM-512; (d) measured at its controller-selected level. "
             "Measured frames include PQ-Frag NACK/ACK datagrams.", fontsize=6.5, color=TEXT2)
    fig.tight_layout()
    save(fig, "fig4_overhead_bytes_frames")


def fig5(C):
    fig, axes = plt.subplots(1, 3, figsize=(7.2, 2.6), gridspec_kw={"width_ratios": [1.2, 1, 1]})
    ad = C[C.scen == "adapt"]
    fx = C[C.scen == "fixed1024"]
    ax = axes[0]
    lv = ad.groupby("seq").ctrl_level.agg(lambda v: pd.to_numeric(v, errors="coerce").mean())
    ax.step(lv.index, lv.values, where="mid", color="#257de0", label="Adaptive (mean level)")
    ax.axhline(1024, color="#f47230", lw=2, ls="--", label="Fixed ML-KEM-1024")
    ax.set_yticks([512, 768, 1024])
    ax.set_xlabel("Re-key index (battery trace decreasing)")
    ax.set_ylabel("ML-KEM parameter set")
    ax.set_title("Controller level")
    ax.legend(loc="lower left", fontsize=6.5)
    ax = axes[1]
    ea = ad[ad.success == 1].groupby("seq").e_total_mj.mean()
    ef = fx[fx.success == 1].groupby("seq").e_total_mj.mean()
    ax.plot(ef.index, ef.values, color="#f47230", ls="--", label="Fixed 1024")
    ax.plot(ea.index, ea.values, color="#257de0", label="Adaptive")
    ax.set_xlabel("Re-key index")
    ax.set_ylabel("Energy per handshake (mJ)")
    ax.set_title("Energy per re-key")
    ax.legend(fontsize=6.5)
    ax = axes[2]
    atk = C[C.scen.str.startswith("atk")]
    names = {"atk_reject": "Forged\nREJECT", "atk_tamper": "Suite\ntamper", "atk_both": "Both"}
    x = np.arange(len(names))
    succ, down = [], []
    for sc in names:
        g = atk[atk.scen == sc]
        succ.append(g.success.mean() * 100)
        down.append(g.downgraded.mean() * 100)
    ax.bar(x - 0.18, succ, 0.34, color="#00b894", ec="white", label="Handshake established")
    ax.bar(x + 0.18, down, 0.34, color="#ec4647", ec="white", hatch="//",
           label="Downgrade succeeded")
    for i in range(len(x)):
        ax.text(x[i] + 0.18, down[i] + 2, f"{down[i]:.0f} %", ha="center", fontsize=7,
                color=TEXT)
    ax.set_xticks(x, list(names.values()))
    ax.set_ylim(0, 125)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_ylabel("Runs (%), n = 40 per attack")
    ax.set_title("Active downgrade attack, 3 hops")
    ax.legend(fontsize=6.5, loc="upper center", ncol=1, bbox_to_anchor=(0.5, 1.0))
    fig.tight_layout()
    save(fig, "fig5_adaptive_and_downgrade")


# --------------------------------------------------------------------------
# Experiment C summaries and criteria
# --------------------------------------------------------------------------
def attack_summary(C):
    atk = C[C.scen.str.startswith("atk")].copy()
    lvl = lambda c: pd.to_numeric(atk[c], errors="coerce")
    # Downgrade: an established key below the initiator's own proposal, below the
    # security floor (512), or a level mismatch between the two parties.
    atk["downgraded"] = ((atk.success == 1) & ((lvl("level_i") < lvl("lvl0_i")) |
                                               (lvl("level_r") != lvl("level_i")))).astype(int)
    C.loc[atk.index, "downgraded"] = atk.downgraded
    rows = []
    for (sc, mac), g in atk.groupby(["scen", "mac"]):
        k = int(g.downgraded.sum())
        lo, hi = wilson(k, len(g))
        rows.append(dict(scenario=sc, mac=mac, runs=len(g), established=int(g.success.sum()),
                         downgrades=k, downgrade_rate_pct=k / len(g) * 100,
                         downgrade_ci_hi_pct=hi * 100,
                         forged_rejects=int(pd.to_numeric(g.atk_forged).sum()),
                         tampered_m1=int(pd.to_numeric(g.atk_tampered).sum()),
                         rejects_ignored=int(pd.to_numeric(g.ignored_i, errors="coerce").sum()),
                         restarts=int(pd.to_numeric(g.restarts, errors="coerce").sum()),
                         median_lat_ms=g[g.success == 1].lat_ms.median()))
    return pd.DataFrame(rows)


def adaptive_summary(C):
    rows = []
    for sc in ("adapt", "fixed1024"):
        g = C[C.scen == sc]
        ok = g[g.success == 1]
        per_seed = ok.groupby("seed").e_total_mj.sum()
        rows.append(dict(scenario=sc, handshakes=len(g), established=int(g.success.sum()),
                         hsr=g.success.mean() * 100,
                         e_total_mj_mean=ok.e_total_mj.mean(),
                         e_total_hi_mj_mean=ok.e_total_hi_mj.mean(),
                         e_per_run_mj_mean=per_seed.mean(),
                         lat_ms_median=ok.lat_ms.median(),
                         share_1024=(g.ctrl_level.astype(str) == "1024").mean() * 100,
                         share_768=(g.ctrl_level.astype(str) == "768").mean() * 100,
                         share_512=(g.ctrl_level.astype(str) == "512").mean() * 100))
    D = pd.DataFrame(rows)
    a, f = D.iloc[0], D.iloc[1]
    D["lifetime_gain_pct"] = [f.e_total_mj_mean / a.e_total_mj_mean * 100 - 100, 0.0]
    return D


def criteria(S, T, ATK, AD):
    rows = []
    g = S[(S.hops == 5) & (S.prr == 0.85)]
    for mac in ("csma", "tsch"):
        c = g[(g.mac == mac) & (g.system == "kem_auth_pqfrag")].iloc[0]
        a = g[(g.mac == mac) & (g.system == "baseline_sig")].iloc[0]
        b = g[(g.mac == mac) & (g.system == "kem_auth_raw")].iloc[0]
        rows.append(dict(criterion=f"#1 HSR gain >= 20 pp at 5 hops, PRR 0.85 ({mac})",
                         value=f"c-a {c.hsr - a.hsr:+.0f} pp, c-b {c.hsr - b.hsr:+.0f} pp",
                         met=bool(c.hsr - a.hsr >= 20 and c.hsr - b.hsr >= 20)))
        for m, lab in (("lat_ms_p95", "p95 latency"), ("e_total_mj_mean", "energy")):
            ok = not math.isnan(a.get(m, np.nan))
            val = (c[m] / a[m] - 1) * 100 if ok else np.nan
            rows.append(dict(criterion=f"#1 {lab} reduction >= 30 % at 5 hops, PRR 0.85 ({mac})",
                             value="baseline never succeeded" if not ok else f"{val:+.1f} %",
                             met=bool(ok and val <= -30) if ok else "n/a (baseline HSR 0)"))
    sub = S[S.n_ok > 0]
    piv = sub.pivot_table(index=["mac", "hops", "prr"], columns="system",
                          values=["bytes_tx_net_mean", "e_total_mj_mean",
                                  "e_total_hi_mj_mean"]).dropna()
    if len(piv):
        def rel(metric, x):
            return (piv[metric][x] / piv[metric]["baseline_sig"] - 1) * 100
        for x, tag, crit in (("kem_auth_raw", "b vs a", True), ("kem_auth_pqfrag", "c vs a", False)):
            rb, re, rh = rel("bytes_tx_net_mean", x), rel("e_total_mj_mean", x), \
                rel("e_total_hi_mj_mean", x)
            pre = "#2" if crit else "(info, #2 metric)"
            rows.append(dict(criterion=f"{pre} >= 40 % fewer bytes on air than ML-KEM + ML-DSA "
                             f"({tag})", value=f"{rb.max():.1f} .. {rb.min():.1f} % over {len(rb)} "
                             "cells where (a) succeeds", met=bool(rb.max() <= -40)))
            rows.append(dict(criterion=f"{pre} >= 30 % less energy per handshake ({tag})",
                             value=f"{re.max():.1f} .. {re.min():.1f} % (eps = 0.2: "
                             f"{rh.max():.1f} .. {rh.min():.1f} %)", met=bool(re.max() <= -30)))
    rows.append(dict(criterion="#2 all security lemmas proven", value="19/19 verified (Phase 3)",
                     met=True))
    gain = AD.lifetime_gain_pct.iloc[0]
    rows.append(dict(criterion="#3 >= 15 % longer lifetime than fixed Level 3 (handshake energy)",
                     value=f"{gain:+.1f} % (whole 15-handshake trace)", met=bool(gain >= 15)))
    low = T[(T.comparison == "d adaptive vs fixed1024 (lowered)") & (T.metric == "e_total_mj")]
    if len(low):
        g2 = (1.0 / (1.0 + low.rel_change_pct.iloc[0] / 100) - 1) * 100
        rows.append(dict(criterion="#3 >= 15 % longer lifetime, low-budget regime only "
                         "(handshakes the controller lowered)",
                         value=f"{g2:+.1f} % (energy {low.rel_change_pct.iloc[0]:+.1f} %)",
                         met=bool(g2 >= 15)))
    rows.append(dict(criterion="#3 zero successful downgrades in all attack runs",
                     value=f"{int(ATK.downgrades.sum())}/{int(ATK.runs.sum())}",
                     met=bool(ATK.downgrades.sum() == 0)))
    return pd.DataFrame(rows)


def md_table(df, cols, fmt=None):
    fmt = fmt or {}
    out = ["| " + " | ".join(h for _, h in cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        cells = []
        for c, _ in cols:
            v = r[c]
            if isinstance(v, (float, np.floating)):
                cells.append("–" if np.isnan(v) else (fmt.get(c, "{:.1f}")).format(v))
            else:
                cells.append(str(v))
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out)


def write_tables(S, T, ATK, AD, K, SB):
    S = S.copy()
    S["system"] = S.system.map(LABEL)
    S["hsr_ci"] = [f"{a:.0f} [{l:.0f}, {h:.0f}]" for a, l, h in zip(S.hsr, S.hsr_ci_lo, S.hsr_ci_hi)]
    S = S.sort_values(["mac", "prr", "hops", "system"], ascending=[True, False, True, True])
    parts = ["## Table A1 - Experiment A per-cell results (successful handshakes)\n",
             md_table(S, [("mac", "MAC"), ("prr", "PRR"), ("hops", "Hops"), ("system", "System"),
                          ("hsr_ci", "HSR % [95 % CI]"), ("lat_ms_p50", "p50 ms"),
                          ("lat_ms_p95", "p95 ms"), ("frames_tx_net_mean", "Frames"),
                          ("bytes_tx_net_mean", "Bytes"), ("nack_mean", "NACKs"),
                          ("e_radio_mj_mean", "Radio mJ"), ("e_crypto_mj_mean", "Crypto mJ"),
                          ("e_total_mj_mean", "Total mJ"), ("e_total_mj_ci_lo", "CI lo"),
                          ("e_total_mj_ci_hi", "CI hi"), ("e_total_hi_mj_mean", "Total mJ eps=0.2")],
                     {"prr": "{:.2f}", "lat_ms_p50": "{:.0f}", "lat_ms_p95": "{:.0f}",
                      "frames_tx_net_mean": "{:.0f}", "bytes_tx_net_mean": "{:.0f}",
                      "nack_mean": "{:.2f}", "e_radio_mj_mean": "{:.2f}",
                      "e_crypto_mj_mean": "{:.3f}", "e_total_mj_mean": "{:.2f}",
                      "e_total_mj_ci_lo": "{:.2f}", "e_total_mj_ci_hi": "{:.2f}",
                      "e_total_hi_mj_mean": "{:.2f}"})]
    T2 = T.copy()
    for c in ("p", "p_holm"):
        T2[c] = T2[c].map(lambda v: f"{v:.2e}")
    parts += ["\n## Table A2 - Hypothesis tests (Holm-Bonferroni over all rows)\n",
              md_table(T2, [("comparison", "Comparison"), ("mac", "MAC"), ("hops", "Hops"),
                            ("prr", "PRR"), ("metric", "Metric"), ("test", "Test"),
                            ("n_x", "n_x"), ("n_y", "n_y"), ("x", "x (median/HSR)"),
                            ("y", "y"), ("rel_change_pct", "Δ %"), ("effect", "Effect"),
                            ("effect_size", "Size"), ("p", "p"), ("p_holm", "p_Holm"),
                            ("significant_0.05", "Sig.")],
                       {"prr": "{:.2f}", "x": "{:.4g}", "y": "{:.4g}", "effect_size": "{:.3f}",
                        "n_x": "{:.0f}", "n_y": "{:.0f}", "hops": "{:.0f}"})]
    if SB is not None:
        parts += ["\n## Table B - Stock QUEUEBUF_CONF_NUM = 8, 1 hop, PRR 1.0\n",
                  md_table(SB, [("system", "System"), ("mac", "MAC"), ("qbuf", "Buffers"),
                                ("runs", "Runs"), ("hsr", "HSR %")], {"hsr": "{:.0f}"})]
    parts += ["\n## Table C1 - Active downgrade attack (full_adaptive, 3 hops)\n",
              md_table(ATK, [(c, c) for c in ATK.columns], {"downgrade_rate_pct": "{:.0f}",
                                                             "downgrade_ci_hi_pct": "{:.1f}",
                                                             "median_lat_ms": "{:.0f}"}),
              "\n## Table C2 - Adaptive controller vs fixed ML-KEM-1024 (CSMA, 3 hops)\n",
              md_table(AD, [(c, c) for c in AD.columns], {"e_total_mj_mean": "{:.2f}",
                                                           "e_total_hi_mj_mean": "{:.2f}",
                                                           "e_per_run_mj_mean": "{:.1f}",
                                                           "lat_ms_median": "{:.0f}"}),
              "\n## Table D - Phase 1 success criteria\n",
              md_table(K, [("criterion", "Criterion"), ("value", "Measured"), ("met", "Met")])]
    with open(os.path.join(RES, "tables.md"), "w") as f:
        f.write("\n".join(parts) + "\n")


RAW_SYSTEMS = ["baseline_sig", "kem_auth_raw"]


def corrected_A():
    """Experiment A with (a) and (b) replaced by their 1152-byte datagram runs."""
    A = load("A")
    a1152, d = load("A1152"), load("D")
    if a1152 is None or d is None:
        sys.exit("A1152_handshakes.csv and D_handshakes.csv are required "
                 "(run_experiments.py parse A1152 / parse D)")
    d = d[d["scen"] == "d1152"]
    A = A[~A["system"].isin(RAW_SYSTEMS)]
    A = pd.concat([A, a1152, d], ignore_index=True)
    A["scen"] = "main"
    A["exp"] = "A"
    return A


def main():
    style()
    A, B, C = corrected_A(), load("B"), load("C")
    S = cell_stats(A)
    S.to_csv(os.path.join(RES, "summary_cells.csv"), index=False, float_format="%.4g")
    SB = None
    if B is not None:
        SB = B.groupby(["system", "mac", "qbuf"]).agg(runs=("success", "size"),
                                                      hsr=("success", "mean")).reset_index()
        SB["hsr"] *= 100
        SB.to_csv(os.path.join(RES, "summary_stock_queuebuf.csv"), index=False)
    C["downgraded"] = 0
    ATK = attack_summary(C)
    ATK.to_csv(os.path.join(RES, "summary_attack.csv"), index=False, float_format="%.4g")
    AD = adaptive_summary(C)
    AD.to_csv(os.path.join(RES, "summary_adaptive.csv"), index=False, float_format="%.4g")
    T = tests(A, C)
    T.to_csv(os.path.join(RES, "summary_stats.csv"), index=False, float_format="%.4g")
    K = criteria(S, T, ATK, AD)
    K.to_csv(os.path.join(RES, "summary_criteria.csv"), index=False)
    write_tables(S, T, ATK, AD, K, SB if B is not None else None)
    fig1(S)
    fig2(S)
    fig3(A)
    fig4(A)
    fig5(C)
    pd.DataFrame([analytic_frames()]).to_csv(os.path.join(RES, "analytic_frames.csv"),
                                             index=False)
    print(f"A={len(A)} B={len(B) if B is not None else 0} C={len(C)} cells={len(S)} "
          f"tests={len(T)} significant={int(T['significant_0.05'].sum())}")


if __name__ == "__main__":
    main()
