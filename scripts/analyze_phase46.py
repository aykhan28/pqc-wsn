#!/usr/bin/env python3
"""Phase 4.6 analysis: active PQ-Frag DoS (Experiment G) and congestion-aware
admission control in the 20-node re-keying storm (Experiment H).

Input : logs/runs/G, logs/runs/H (raw Cooja logs, parsed here into CSV)
Output: experiments/results/G_handshakes.csv, summary_G.csv, summary_G_tests.csv,
        H_nodes.csv, H_runs.csv, summary_H.csv, summary_H_tests.csv
        figures/fig9_pqfrag_dos_resilience, fig10_storm_mitigation_20node
        (.png at 300 dpi and .pdf)

Experiment G (3 hops, lossless links, node 3 = on-path adversary next to the
initiator, 3 handshakes per run): per handshake, the honest endpoints'
application bytes (initiator + responder UDP payload sent), the radio energy of
the honest nodes {1, 2, 4} (background-corrected, analyze_results energy model)
and the adversary's injected bytes. Amplification factor = honest bytes of a
handshake under attack / mean honest bytes without attack (same MAC and guard
setting); cost ratio = extra honest bytes / injected bytes.
"""
import os
import sys

import numpy as np
import pandas as pd
from scipy import stats

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import analyze_phase45 as p45  # noqa: E402
import analyze_results as ar  # noqa: E402
import run_experiments as rx  # noqa: E402
from analyze_results import (COLOR, HATCH, LABEL, TEXT, TEXT2, boot_ci, holm, plt, save,  # noqa: E402
                             style, wilson)

RES = ar.RES
RUNS = os.path.join(ROOT, "logs", "runs")
HONEST = (1, 2, 4)
ATK_NODE = 3
G_SCEN = ["plain", "plain_atk", "guard", "guard_atk"]
G_LABEL = {"plain": "PQ-Frag, no attack", "plain_atk": "PQ-Frag, under attack",
           "guard": "PQ-Frag + Guard, no attack", "guard_atk": "PQ-Frag + Guard, under attack"}
G_COLOR = {"plain": "#f47230", "plain_atk": "#f47230", "guard": "#00b894", "guard_atk": "#00b894"}
G_HATCH = {"plain": "", "plain_atk": "//", "guard": "", "guard_atk": "//"}
H_SYSTEMS = ["baseline_sig", "kem_auth_pqfrag", "full_adaptive", "full_adaptive_adm"]
H_LABEL = dict(LABEL, full_adaptive_adm="(d) + admission control")
H_COLOR = dict(COLOR, full_adaptive_adm="#7a4fd6")
H_HATCH = dict(HATCH, full_adaptive_adm="\\\\")


def write(df, name):
    df.to_csv(os.path.join(RES, name), index=False, float_format="%.6g")


def energy_mj(raw):
    """analyze_results energy model on a dict of summed TM deltas."""
    return (raw["e_tx_us"] * ar.P_TX_MW / 1e6 +
            (raw["bytes_rx"] + ar.PHY_OVERHEAD * raw["frames_rx"]) * ar.US_PER_BYTE * ar.P_RX_MW
            / 1e6)


# --------------------------------------------------------------------------
# Experiment G
# --------------------------------------------------------------------------
def parse_g():
    base = os.path.join(RUNS, "G")
    jobs = {j["name"]: j for j in rx.matrix("G", range(1, rx.G_SEEDS + 1))}
    rows = []
    for name in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        j = jobs.get(name)
        if j is None or not os.path.exists(os.path.join(base, name, "result.txt")):
            continue
        events, tm = rx.parse_log(os.path.join(base, name, "COOJA.testlog"))
        hs_i = {int(kv["seq"]): kv for t, n, k, kv in events if k == "PQCW_HS" and n == 4}
        hs_r = {}
        for t, n, k, kv in events:
            if k == "PQCW_HS" and n == 1:
                hs_r.setdefault(kv["sid"], []).append(kv)
        atk = {kv["tag"]: kv for t, n, k, kv in events if k == "PQCW_ATKS" and n == ATK_NODE}
        guard = {(n, kv["tag"]): kv for t, n, k, kv in events if k == "PQCW_GUARD"}
        for seq in range(rx.G_REKEYS):
            b, e = f"b{seq}", f"e{seq}"
            if not all((n, b) in tm and (n, e) in tm for n in (1, 2, 3, 4)):
                continue
            ki = hs_i.get(seq, {})
            kr = (hs_r.get(ki.get("sid")) or [{}])[-1] if ki else {}

            def d(n, f):
                return tm[(n, e)][f] - tm[(n, b)][f]
            raw_h = {f: sum(d(n, f) for n in HONEST) for f in ("e_tx_us", "bytes_rx", "frames_rx",
                                                               "bytes_tx", "frames_tx")}
            _, net, _ = rx.net_cost(tm, list(HONEST), seq)
            row = dict(run=name, scen=j["scen"], mac=j["mac"], seed=j["seed"], seq=seq,
                       guard=int(j["scen"].startswith("guard")),
                       attack=int(j["scen"].endswith("_atk")),
                       status_i=ki.get("status", "NONE"), status_r=kr.get("status", "NONE"),
                       success=int(ki.get("status") == "OK" and kr.get("status") == "OK"),
                       lat_ms=float(ki["lat_ms"]) if ki.get("status") == "OK" else np.nan,
                       rounds_i=int(ki.get("rounds", 0)) if ki else np.nan,
                       app_bytes=d(1, "app_tx_bytes") + d(4, "app_tx_bytes"),
                       app_dgrams=d(1, "app_tx_dgrams") + d(4, "app_tx_dgrams"),
                       mac_bytes_honest=raw_h["bytes_tx"], frames_honest=raw_h["frames_tx"],
                       e_radio_honest_mj=energy_mj(net) if net else np.nan,
                       e_radio_honest_raw_mj=energy_mj(raw_h),
                       e_radio_atk_mj=energy_mj({f: d(ATK_NODE, f) for f in
                                                 ("e_tx_us", "bytes_rx", "frames_rx")}))
            ab, ae = atk.get(b), atk.get(e)
            for f in ("nack_forged", "data_forged", "forged_bytes", "forge_dropped"):
                row[f] = (int(ae[f]) - (int(ab[f]) if ab else 0)) if ae else 0
            for f in ("fb_auth", "fb_replay", "fb_merged", "fb_clipped", "rx_forged",
                      "rx_evicted", "rx_conflicts", "rx_pooled"):
                row[f] = sum(int(guard[(n, e)][f]) - int(guard[(n, b)][f]) for n in (1, 4)
                             if (n, e) in guard and (n, b) in guard)
            rows.append(row)
    G = pd.DataFrame(rows)
    ref = G[G.attack == 0].groupby(["mac", "guard"]).app_bytes.mean()
    G["amplification"] = [r.app_bytes / ref[(r.mac, r.guard)] for r in G.itertuples()]
    G["extra_per_injected"] = [(r.app_bytes - ref[(r.mac, r.guard)]) / r.forged_bytes
                               if r.forged_bytes else np.nan for r in G.itertuples()]
    write(G, "G_handshakes.csv")
    return G


def exp_g(G):
    rows = []
    for (mac, scen), g in G.groupby(["mac", "scen"]):
        ok = int(g.success.sum())
        lo, hi = wilson(ok, len(g))
        row = dict(mac=mac, scen=scen, handshakes=len(g), ok=ok, hsr=100 * ok / len(g),
                   hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi,
                   lat_med_ms=g.lat_ms.median(), lat_p95_ms=p45.p95(g.lat_ms.dropna()))
        for c in ("app_bytes", "amplification", "e_radio_honest_mj", "e_radio_atk_mj",
                  "forged_bytes", "nack_forged", "data_forged", "rounds_i", "fb_replay",
                  "fb_merged", "fb_clipped", "rx_forged", "rx_conflicts", "rx_pooled",
                  "extra_per_injected"):
            v = g[c].dropna().values
            row[c] = v.mean() if len(v) else np.nan
            if c in ("app_bytes", "amplification", "e_radio_honest_mj") and len(v) > 1:
                row[c + "_ci_lo"], row[c + "_ci_hi"] = boot_ci(v)
        row["amplification_max"] = g.amplification.max()
        rows.append(row)
    S = pd.DataFrame(rows)
    write(S, "summary_G.csv")
    tests = []
    for mac, g in G.groupby("mac"):
        for a, b in (("guard_atk", "plain_atk"), ("guard", "plain"), ("guard_atk", "guard")):
            x, y = g[g.scen == a], g[g.scen == b]
            t = stats.fisher_exact([[x.success.sum(), len(x) - x.success.sum()],
                                    [y.success.sum(), len(y) - y.success.sum()]])
            tests.append(dict(mac=mac, a=a, b=b, metric="hsr", mean_a=100 * x.success.mean(),
                              mean_b=100 * y.success.mean(), test="fisher", p=t.pvalue,
                              cliffs_delta=np.nan))
            for m in ("app_bytes", "e_radio_honest_mj"):
                u = stats.mannwhitneyu(x[m].dropna(), y[m].dropna(), alternative="two-sided")
                tests.append(dict(mac=mac, a=a, b=b, metric=m, mean_a=x[m].mean(),
                                  mean_b=y[m].mean(), test="mannwhitney", p=u.pvalue,
                                  cliffs_delta=ar.cliffs_delta(x[m].dropna(), y[m].dropna())))
    T = pd.DataFrame(tests)
    T["p_holm"] = holm(T.p.values)
    write(T, "summary_G_tests.csv")
    return S, T


def fig9(S):
    macs = ["csma", "tsch"]
    fig, axes = plt.subplots(1, 3, figsize=(7.4, 2.7))
    w = 0.2
    panels = (("hsr", "hsr_ci_lo", "hsr_ci_hi", "Handshake success (%)", 1.0),
              ("amplification", "amplification_ci_lo", "amplification_ci_hi",
               "Honest bytes per handshake\n(x no-attack mean)", 1.0),
              ("e_radio_honest_mj", "e_radio_honest_mj_ci_lo", "e_radio_honest_mj_ci_hi",
               "Radio energy per handshake,\nhonest nodes (mJ)", 1.0))
    for ax, (m, lo_c, hi_c, ylab, _) in zip(axes, panels):
        for i, sc in enumerate(G_SCEN):
            v, lo, hi = [], [], []
            for mac in macs:
                r = S[(S.mac == mac) & (S.scen == sc)].iloc[0]
                v.append(r[m])
                lo.append(max(0.0, r[m] - r[lo_c]))
                hi.append(max(0.0, r[hi_c] - r[m]))
            x = np.arange(len(macs)) + (i - 1.5) * w
            ax.bar(x, v, w * 0.92, color=G_COLOR[sc], hatch=G_HATCH[sc], ec="white", lw=0,
                   label=G_LABEL[sc])
            ax.errorbar(x, v, yerr=[lo, hi], fmt="none", ecolor=TEXT, elinewidth=0.8, capsize=1.5)
            if m == "hsr":
                for xx, vv, hh in zip(x, v, hi):
                    ax.text(xx, vv + hh + 1.5, f"{vv:.0f}", ha="center", fontsize=6.5,
                            color=TEXT2)
        ax.set_xticks(np.arange(len(macs)))
        ax.set_xticklabels([mm.upper() for mm in macs])
        ax.set_ylabel(ylab)
        ax.grid(axis="x", visible=False)
    axes[0].set_ylim(0, 112)
    axes[1].axhline(1.0, color=TEXT2, lw=0.8, ls=":")
    h, lab = axes[0].get_legend_handles_labels()
    fig.legend(h, lab, loc="upper center", bbox_to_anchor=(0.5, 1.1), ncol=4, frameon=False,
               fontsize=7)
    fig.text(0.01, -0.04, "3 hops, lossless links, on-path adversary next to the initiator: "
             f"{rx.G_SEEDS} seeds x {rx.G_REKEYS} handshakes per cell; 95 % Wilson / bootstrap "
             "CIs. Amplification and energy over all attempts.", fontsize=6.5, color=TEXT2)
    fig.tight_layout()
    save(fig, "fig9_pqfrag_dos_resilience")


# --------------------------------------------------------------------------
# Experiment H
# --------------------------------------------------------------------------
def exp_h(N, R):
    R = R.copy()
    R["psw_rate"] = R.psw_storm / R.storm_s * 100 / 20  # per node per 100 s of storm
    rows = []
    for (mac, s), g in R.groupby(["mac", "system"]):
        nn = N[(N.mac == mac) & (N.system == s)]
        ok = int(nn.success.sum())
        lo, hi = wilson(ok, len(nn))
        lat = nn[nn.success == 1].lat_ms
        row = dict(mac=mac, system=s, runs=len(g), handshakes=len(nn), ok=ok,
                   hsr=100 * ok / len(nn), hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi,
                   lat_med_ms=lat.median(), lat_p95_ms=p45.p95(lat))
        for c in ("pdr_warm", "pdr_storm", "pdr_cool", "pdr_storm_deep", "psw_storm",
                  "psw_cool", "psw_rate", "tsch_leave_storm", "tsch_leave_cool", "storm_s",
                  "e_per_node_net_mj", "adm_defer_storm", "adm_forced_storm",
                  "adm_defer_s_storm"):
            row[c] = g[c].mean()
            if len(g) > 1:
                row[c + "_ci_lo"], row[c + "_ci_hi"] = boot_ci(g[c].values)
        for dd in range(1, 6):
            x = nn[nn.depth == dd]
            row[f"hsr_depth{dd}"] = 100 * x.success.mean() if len(x) else np.nan
        rows.append(row)
    S = pd.DataFrame(rows)
    write(S, "summary_H.csv")
    tests = []
    for mac, g in R.groupby("mac"):
        for a, b in (("full_adaptive_adm", "full_adaptive"), ("full_adaptive_adm", "baseline_sig"),
                     ("full_adaptive_adm", "kem_auth_pqfrag")):
            for m in ("hsr", "pdr_storm", "pdr_cool", "psw_rate", "tsch_leave_storm",
                      "e_per_node_net_mj"):
                x, y = g[g.system == a][m], g[g.system == b][m]
                if len(x) < 2 or len(y) < 2 or (mac == "csma" and m == "tsch_leave_storm"):
                    continue
                u = stats.mannwhitneyu(x, y, alternative="two-sided")
                tests.append(dict(mac=mac, a=a, b=b, metric=m, mean_a=x.mean(), mean_b=y.mean(),
                                  p=u.pvalue, cliffs_delta=ar.cliffs_delta(x, y)))
    T = pd.DataFrame(tests)
    if len(T):
        T["p_holm"] = holm(T.p.values)
        write(T, "summary_H_tests.csv")
    return S, T


def fig10(S):
    macs = [m for m in ("csma", "tsch") if len(S[S.mac == m])]
    fig, axes = plt.subplots(1, 3, figsize=(7.4, 2.7))
    w = 0.2
    panels = (("hsr", "Handshake success (%)"),
              ("pdr_storm", "Background PDR during\nre-keying (%)"),
              ("psw_rate", "RPL parent switches\nper node per 100 s"))
    for ax, (m, ylab) in zip(axes, panels):
        for i, s in enumerate(H_SYSTEMS):
            v, lo, hi, cool = [], [], [], []
            for mac in macs:
                r = S[(S.mac == mac) & (S.system == s)]
                if not len(r):
                    v.append(np.nan)
                    lo.append(0)
                    hi.append(0)
                    cool.append(np.nan)
                    continue
                r = r.iloc[0]
                v.append(r[m])
                lo.append(max(0.0, r[m] - r[m + "_ci_lo"]))
                hi.append(max(0.0, r[m + "_ci_hi"] - r[m]))
                cool.append(r["pdr_cool"])
            x = np.arange(len(macs)) + (i - 1.5) * w
            ax.bar(x, v, w * 0.92, color=H_COLOR[s], hatch=H_HATCH[s], ec="white", lw=0,
                   label=H_LABEL[s])
            ax.errorbar(x, v, yerr=[lo, hi], fmt="none", ecolor=TEXT, elinewidth=0.8, capsize=1.5)
            if m == "pdr_storm":
                ax.scatter(x, cool, marker="_", s=60, color=TEXT, zorder=3,
                           label="after re-keying (cool-down)" if i == 0 else None)
        ax.set_xticks(np.arange(len(macs)))
        ax.set_xticklabels([mm.upper() for mm in macs])
        ax.set_ylabel(ylab)
        ax.grid(axis="x", visible=False)
    axes[0].set_ylim(0, 100)
    axes[1].set_ylim(0, 105)
    h, lab = axes[0].get_legend_handles_labels()
    h2, lab2 = axes[1].get_legend_handles_labels()
    k = lab2.index("after re-keying (cool-down)")
    fig.legend(h + [h2[k]], lab + [lab2[k]], loc="upper center", bbox_to_anchor=(0.5, 1.1),
               ncol=5, frameon=False, fontsize=7)
    fig.text(0.01, -0.04, "20-node RPL mesh (UDGM RX 0.90), all 19 sensors re-key within the "
             "storm window, 32 B readings every 15 s; 10 seeds per bar; 95 % Wilson (HSR) / "
             "bootstrap CIs.", fontsize=6.5, color=TEXT2)
    fig.tight_layout()
    save(fig, "fig10_storm_mitigation_20node")


def main():
    style()
    which = sys.argv[1:] or ["G", "H"]
    if "G" in which:
        G = parse_g()
        SG, TG = exp_g(G)
        fig9(SG)
        print(SG[["mac", "scen", "handshakes", "hsr", "amplification", "amplification_max",
                  "e_radio_honest_mj", "forged_bytes", "extra_per_injected"]].to_string())
        print(TG.to_string())
    if "H" in which:
        N, R = p45.parse_mesh("H")
        SH, TH = exp_h(N, R)
        fig10(SH)
        print(SH[["mac", "system", "runs", "hsr", "pdr_warm", "pdr_storm", "pdr_cool",
                  "psw_rate", "tsch_leave_storm", "adm_defer_storm", "storm_s"]].to_string())
        print(TH.to_string())


if __name__ == "__main__":
    main()
