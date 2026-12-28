#!/usr/bin/env python3
"""Phase 4.7a, Step 3: Orchestra + TSCH burst mode (TSCH_CONF_BURST_MAX_LEN 0/4/8)
sub-matrix on the fixed firmware (PQCW_FIX47=1) with the PQCW_BST probe.

I1: 3-system chain (1/3/5 hops, RX 1.00/0.85, 10 seeds); I2: 20-node TSCH storm
((c), (d) + admission, 10 seeds, 600 s recovery window). Writes only to
experiments/results/phase4_7a/ and figures/fig11_tsch_burst_baseline.{png,pdf}.

Statistics: HSR with Wilson CIs and Fisher exact tests; latency, energy and duty
cycle with Mann-Whitney U on per-handshake (I1) or per-run (I2) values;
median latency CI by bootstrap; p95 latency pooled over seeds with a 95 % CI from
a bootstrap over seeds. BURST 4 and BURST 8 are tested against BURST 0 in the
same cell; Holm-Bonferroni over all tests of an experiment.
"""
import glob
import os
import re
import sys
import tempfile

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
import analyze_phase45 as p45  # noqa: E402
import analyze_phase47a_iso as iso  # noqa: E402
import analyze_results as ar  # noqa: E402
import run_experiments as rx  # noqa: E402

ROOT = iso.ROOT
OUT = iso.OUT
RUNS = iso.RUNS
KV = re.compile(r"(\w+)=(-?[\w.]+)")
SLOT_MS = 10.0          # Contiki-NG default TSCH timeslot
UNICAST_PERIOD = 17     # Orchestra unicast slotframe length
BURSTS = (0, 4, 8)
SF = ("eb", "uc", "common")


def write(df, name):
    df.to_csv(os.path.join(OUT, name), index=False, float_format="%.6g")


def bst_lines(log):
    """{(node, tag, side): dict(slots, overlap, eb, uc, common)} from PQCW_BST."""
    d = {}
    for line in open(log, errors="replace"):
        p = line.split(":", 2)
        if len(p) < 3 or not p[2].startswith("PQCW_BST"):
            continue
        kv = dict(KV.findall(p[2]))
        d[(int(kv["id"]), kv["tag"], kv["side"])] = {
            k: int(kv[k]) for k in ("slots", "overlap", "eb", "uc", "common")}
    return d


def bst_delta(b, a_tag, b_tag, side):
    tot = dict(slots=0, overlap=0, eb=0, uc=0, common=0)
    nodes = {n for n, t, s in b if t == b_tag and s == side}
    for n in nodes:
        x = b.get((n, b_tag, side))
        y = b.get((n, a_tag, side), dict.fromkeys(tot, 0))
        for k in tot:
            tot[k] += x[k] - y[k]
    return tot


# --------------------------------------------------------------------------
# I1 chain
# --------------------------------------------------------------------------
def parse_i1():
    old_res, old_ar = rx.RES_DIR, ar.RES
    rx.RES_DIR, ar.RES = OUT, OUT
    try:
        rx.parse("I1")
        A = ar.load("I1")
    finally:
        rx.RES_DIR, ar.RES = old_res, old_ar
    A["burst"] = A.scen.str.replace("burst", "").astype(int)
    nodes = A.hops + 1
    A["duty_pct"] = 100 * (pd.to_numeric(A.e_tx_us_raw, errors="coerce")
                           + pd.to_numeric(A.e_listen_us_raw, errors="coerce")) \
        / (nodes * A.dur_ms * 1000)
    A["crypto_ms"] = (A.cycles_i.fillna(0) + A.cycles_r.fillna(0)) / ar.F_CPU * 1000
    rows = []
    for _, r in A.iterrows():
        log = os.path.join(RUNS, "I1", r["name"], "COOJA.testlog")
        b = bst_lines(log) if os.path.exists(log) else {}
        tx = bst_delta(b, f"b{r.seq}", f"e{r.seq}", "tx")
        rxd = bst_delta(b, f"b{r.seq}", f"e{r.seq}", "rx")
        rows.append({**{f"tx_{k}": v for k, v in tx.items()},
                     **{f"rx_{k}": v for k, v in rxd.items()}})
    A = pd.concat([A.reset_index(drop=True), pd.DataFrame(rows)], axis=1)
    write(A, "I1_handshakes_burst.csv")
    return A


def i1_summary(A):
    rows = []
    for (s, h, prr, b), g in A.groupby(["system", "hops", "prr", "burst"]):
        ok = g[g.success == 1]
        lo, hi = ar.wilson(len(ok), len(g))
        mlo, mhi = ar.boot_ci(ok.lat_ms.values, np.median) if len(ok) > 1 else (np.nan, np.nan)
        q, qlo, qhi = iso.p95_seed_ci(ok)
        # Idealised bound for a dedicated (temporary) cell schedule: every link-layer
        # frame of the handshake in its own consecutive timeslot, plus crypto time.
        ideal = (ok.frames_tx_net * SLOT_MS + ok.crypto_ms).median()
        rows.append(dict(system=s, hops=h, prr=prr, burst=b, n=len(g), ok=len(ok),
                         hsr=100 * len(ok) / len(g), hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi,
                         lat_med_ms=ok.lat_ms.median(), lat_med_ci_lo=mlo, lat_med_ci_hi=mhi,
                         lat_p95_ms=q, lat_p95_ci_lo=qlo, lat_p95_ci_hi=qhi,
                         e_total_mj=ok.e_total_mj.mean(), e_radio_mj=ok.e_radio_mj.mean(),
                         duty_pct=ok.duty_pct.mean(), frames_tx=ok.frames_tx_net.mean(),
                         lat_ideal_ms=ideal,
                         tx_burst_slots=g.tx_slots.mean(), rx_burst_slots=g.rx_slots.mean(),
                         rx_overlap=g.rx_overlap.mean(), rx_overlap_eb=g.rx_eb.mean(),
                         rx_overlap_uc=g.rx_uc.mean(), rx_overlap_common=g.rx_common.mean(),
                         tx_overlap=g.tx_overlap.mean(), tx_overlap_eb=g.tx_eb.mean(),
                         tx_overlap_uc=g.tx_uc.mean(), tx_overlap_common=g.tx_common.mean()))
    S = pd.DataFrame(rows)
    b0 = S[S.burst == 0].set_index(["system", "hops", "prr"])
    S = S.join(b0[["lat_med_ms", "lat_ideal_ms"]].rename(
        columns={"lat_med_ms": "lat_med_b0", "lat_ideal_ms": "lat_ideal_b0"}),
        on=["system", "hops", "prr"])
    S["lat_gain_pct"] = 100 * (S.lat_med_b0 - S.lat_med_ms) / S.lat_med_b0
    # Share of the idealised dedicated-cell gain obtained by burst mode.
    S["share_of_ideal_gain_pct"] = 100 * (S.lat_med_b0 - S.lat_med_ms) \
        / (S.lat_med_b0 - S.lat_ideal_b0)
    write(S, "summary_I1.csv")
    return S


def i1_tests(A):
    rows = []
    for (s, h, prr), g in A.groupby(["system", "hops", "prr"]):
        g0 = g[g.burst == 0]
        for b in (4, 8):
            gb = g[g.burst == b]
            tab = [[int(gb.success.sum()), int((gb.success == 0).sum())],
                   [int(g0.success.sum()), int((g0.success == 0).sum())]]
            rows.append(dict(system=s, hops=h, prr=prr, burst=b, metric="hsr",
                             value_b=100 * gb.success.mean(), value_0=100 * g0.success.mean(),
                             p=stats.fisher_exact(tab)[1], cliffs_delta=np.nan))
            for m in ("lat_ms", "e_total_mj", "duty_pct"):
                x, y = gb[gb.success == 1][m].dropna(), g0[g0.success == 1][m].dropna()
                if len(x) < 2 or len(y) < 2:
                    continue
                u = stats.mannwhitneyu(x, y, alternative="two-sided")
                rows.append(dict(system=s, hops=h, prr=prr, burst=b, metric=m,
                                 value_b=x.median(), value_0=y.median(), p=u.pvalue,
                                 cliffs_delta=ar.cliffs_delta(x, y)))
    T = pd.DataFrame(rows)
    T["p_holm"] = ar.holm(T.p.values)
    write(T, "summary_I1_tests.csv")
    return T


# --------------------------------------------------------------------------
# I2 20-node storm
# --------------------------------------------------------------------------
def parse_i2():
    N, R = iso.parse_mesh("I2")
    for X in (N, R):
        X["burst"] = X.run.str.extract(r"_b(\d)_s\d+$")[0].astype(int)
    rows = []
    for name in R.run:
        b = bst_lines(os.path.join(RUNS, "I2", name, "COOJA.testlog"))
        row = dict(run=name)
        for a, z, lab in (("w", "s", "warm"), ("s", "x", "storm"), ("x", "z", "recovery")):
            for side in ("tx", "rx"):
                for k, v in bst_delta(b, a, z, side).items():
                    row[f"{side}_{k}_{lab}"] = v
        rows.append(row)
    R = R.merge(pd.DataFrame(rows), on="run")
    write(R, "I2_runs.csv")
    write(N, "I2_nodes.csv")
    return N, R


def i2_summary(N, R):
    rows = []
    for (s, b), g in R.groupby(["system", "burst"]):
        nn = N[(N.system == s) & (N.burst == b)]
        ok = nn[nn.success == 1]
        lo, hi = ar.wilson(len(ok), len(nn))
        q, qlo, qhi = iso.p95_seed_ci(ok)
        row = dict(system=s, burst=b, runs=len(g), hsr=100 * len(ok) / len(nn),
                   hsr_ci_lo=100 * lo, hsr_ci_hi=100 * hi, lat_med_ms=ok.lat_ms.median(),
                   lat_p95_ms=q, lat_p95_ci_lo=qlo, lat_p95_ci_hi=qhi)
        for c in ("pdr_warm", "pdr_storm", "pdr_cool", "psw_rate", "tsch_leave_storm",
                  "tsch_leave_cool", "e_per_node_net_mj", "storm_s",
                  "rx_slots_storm", "rx_overlap_storm", "rx_eb_storm", "rx_uc_storm",
                  "rx_common_storm", "tx_slots_storm", "tx_overlap_storm",
                  "rx_slots_recovery", "rx_overlap_recovery"):
            row[c] = g[c].mean()
            if c in ("pdr_storm", "pdr_cool", "e_per_node_net_mj"):
                row[c + "_ci_lo"], row[c + "_ci_hi"] = ar.boot_ci(g[c].values)
        rows.append(row)
    S = pd.DataFrame(rows)
    write(S, "summary_I2.csv")
    tests = []
    for s, g in R.groupby("system"):
        for b in (4, 8):
            for m in ("hsr", "pdr_storm", "pdr_cool", "psw_rate", "tsch_leave_storm",
                      "e_per_node_net_mj"):
                x, y = g[g.burst == b][m], g[g.burst == 0][m]
                u = stats.mannwhitneyu(x, y, alternative="two-sided")
                tests.append(dict(system=s, burst=b, metric=m, mean_b=x.mean(), mean_0=y.mean(),
                                  p=u.pvalue, cliffs_delta=ar.cliffs_delta(x, y)))
    T = pd.DataFrame(tests)
    T["p_holm"] = ar.holm(T.p.values)
    write(T, "summary_I2_tests.csv")
    return S, T


# --------------------------------------------------------------------------
# Figure 11
# --------------------------------------------------------------------------
# Burst length is ordinal: one blue ramp, light -> dark (steps 250/450/650 of the
# reference sequential ramp, validated as an ordinal ramp), plus distinct markers
# and line styles so the encoding never relies on colour alone.
B_COLOR = {0: "#84b9f3", 4: "#257de0", 8: "#0f4a96"}  # validated ordinal ramp
B_MARK = {0: "o", 4: "s", 8: "D"}
B_LS = {0: ":", 4: "--", 8: "-"}


def fig11(S1, S2):
    ar.style()
    systems = ["baseline_sig", "kem_auth_pqfrag", "full_adaptive"]
    fig, axes = plt.subplots(2, 4, figsize=(11, 5.2))
    for row, prr in enumerate((1.0, 0.85)):
        for col, s in enumerate(systems):
            ax = axes[row, col]
            for b in BURSTS:
                d = S1[(S1.system == s) & (S1.prr == prr) & (S1.burst == b)].sort_values("hops")
                yerr = [d.lat_med_ms - d.lat_med_ci_lo, d.lat_med_ci_hi - d.lat_med_ms]
                ax.errorbar(d.hops, d.lat_med_ms / 1000, yerr=np.array(yerr) / 1000,
                            color=B_COLOR[b], marker=B_MARK[b], ls=B_LS[b], ms=5, capsize=2,
                            label=f"BURST {b}")
            # Cells without any successful handshake have no latency: mark them.
            fails = S1[(S1.system == s) & (S1.prr == prr) & (S1.burst > 0) & (S1.hsr == 0)]
            for hops in sorted(fails.hops.unique()):
                bs = "/".join(str(int(x)) for x in sorted(fails[fails.hops == hops].burst))
                ax.annotate(f"BURST {bs}:\nHSR 0 %", (hops, 0.03), xycoords=("data", "axes fraction"),
                            ha="center", va="bottom", fontsize=6, color="#333")
                ax.plot([hops], [0.0], marker="x", color=B_COLOR[8], ms=6, mew=1.5,
                        transform=ax.get_xaxis_transform(), clip_on=False)
            ax.set_xticks([1, 3, 5])
            ax.set_title(f"{ar.LABEL[s]}, RX {int(prr * 100)} %", fontsize=8)
            ax.set_xlabel("hops")
            if col == 0:
                ax.set_ylabel("median handshake latency (s)")
    # I2: HSR and PDR per burst for the two mesh systems
    ax = axes[0, 3]
    w = 0.25
    i2sys = ["kem_auth_pqfrag", "full_adaptive_adm"]
    lab2 = {"kem_auth_pqfrag": "(c)", "full_adaptive_adm": "(d) + adm."}
    xs = np.arange(len(i2sys))
    for k, b in enumerate(BURSTS):
        d = S2[S2.burst == b].set_index("system").reindex(i2sys)
        ax.bar(xs + (k - 1) * w, d.pdr_storm, w * 0.92, color=B_COLOR[b], label=f"BURST {b}",
               yerr=[d.pdr_storm - d.pdr_storm_ci_lo, d.pdr_storm_ci_hi - d.pdr_storm],
               capsize=2, ecolor="#555")
    ax.set_xticks(xs, [lab2[s] for s in i2sys])
    ax.set_ylabel("background PDR during storm (%)")
    ax.set_title("20-node TSCH storm", fontsize=8)
    ax.set_ylim(0, 100)
    ax = axes[1, 3]
    for k, b in enumerate((4, 8)):
        r = S2[S2.burst == b][["rx_slots_storm", "rx_eb_storm", "rx_uc_storm",
                               "rx_common_storm"]].sum()
        tot = r.rx_slots_storm
        parts = [r.rx_eb_storm, r.rx_uc_storm, r.rx_common_storm]
        ax.bar(k, 100 * sum(parts) / max(tot, 1), 0.6, color=B_COLOR[b])
        ax.text(k, 100 * sum(parts) / max(tot, 1) + 1,
                f"EB {100 * parts[0] / max(tot, 1):.1f}\nuc {100 * parts[1] / max(tot, 1):.1f}"
                f"\ncom {100 * parts[2] / max(tot, 1):.1f}", ha="center", va="bottom", fontsize=6)
    ax.set_xticks([0, 1], ["BURST 4", "BURST 8"])
    ax.set_ylabel("burst slots on a scheduled cell (%)")
    ax.set_title("Storm: burst/Orchestra overlap", fontsize=8)
    ax.set_ylim(0, 100)
    h, l = axes[0, 0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.02))
    fig.tight_layout(rect=(0, 0, 1, 0.96))
    ar.save(fig, "fig11_tsch_burst_baseline")


def main():
    pd.set_option("display.width", 250)
    what = sys.argv[1:] or ["i1", "i2", "fig"]
    S1 = S2 = None
    if "i1" in what or "fig" in what:
        A = parse_i1()
        S1 = i1_summary(A)
        T1 = i1_tests(A)
        print(S1[["system", "hops", "prr", "burst", "hsr", "lat_med_ms", "lat_p95_ms",
                  "lat_gain_pct", "share_of_ideal_gain_pct", "e_total_mj", "duty_pct",
                  "rx_burst_slots", "rx_overlap", "rx_overlap_eb", "rx_overlap_uc",
                  "rx_overlap_common"]].round(2).to_string())
        print(T1[T1.p_holm < 0.05].round(4).to_string())
    if "i2" in what or "fig" in what:
        N, R = parse_i2()
        S2, T2 = i2_summary(N, R)
        print(S2.round(2).to_string())
        print(T2.round(4).to_string())
    if "fig" in what:
        fig11(S1, S2)


if __name__ == "__main__":
    main()
