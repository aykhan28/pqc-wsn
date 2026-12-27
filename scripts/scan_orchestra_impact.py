#!/usr/bin/env python3
"""Phase 4.7a impact scan of the Orchestra RPL non-storing Tx-cell defect
(contiki-ng/contiki-ng#3354) over all TSCH runs of Phases 4-4.6.

The defect strands unicast packets after a time-source change whose old time
source is still a neighbour. In TSCH with RPL the time source follows the RPL
preferred parent, so the exposure of a run is its number of parent switches
after the initial parent selection. The existing logs carry:

- PQCW_NET (Experiments G and H): cumulative RPL parent switches per node
  (RPL_CALLBACK_PARENT_SWITCH, including the first selection from no parent);
- full mote logs (Ddiag, Fdiag, Hdiag*): RPL "parent switch" lines, TSCH
  "can't send packet" (queue full) errors and RPL "local repair (DAO max rtx)";
- PQCW_HS: handshake outcomes (every experiment).

Runs without these fields (A, A1152, Areg, B, C, D, D2, E, F) are reported with
their handshake outcomes only. Old result CSVs are read, never written.

Output: experiments/results/phase4_7a/orchestra_impact_runs.csv and
        experiments/results/phase4_7a/orchestra_impact_summary.csv
"""
import collections
import glob
import os
import re

import pandas as pd

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RUNS = os.path.join(ROOT, "logs", "runs")
OUT = os.path.join(ROOT, "experiments", "results", "phase4_7a")
EXPS = ("A", "A1152", "Areg", "B", "C", "D", "D2", "Ddiag", "E", "F", "Fdiag", "G", "H", "Hdiag")
KV = re.compile(r"(\w+)=(\S+)")


def scan_run(path):
    psw_last = {}
    hs_i = collections.Counter()
    full = rpl_sw = cant_send = dao_rtx = 0
    nodes = set()
    for line in open(path, errors="replace"):
        p = line.split(":", 2)
        if len(p) < 3 or not p[0].isdigit():
            continue
        m = p[2]
        if m.startswith("PQCW_"):
            if m.startswith("PQCW_NET"):
                d = dict(KV.findall(m))
                psw_last[int(d["id"])] = int(d["psw"])
            elif m.startswith("PQCW_HS") and "role=I" in m:
                d = dict(KV.findall(m))
                hs_i["ok" if d.get("status") == "OK" else "fail"] += 1
            elif m.startswith("PQCW_BOOT"):
                nodes.add(p[1])
            continue
        if m.startswith("["):
            full = 1
            if "parent switch" in m:
                rpl_sw += 1
            elif "can't send packet" in m:
                cant_send += 1
            elif "local repair (DAO max rtx)" in m:
                dao_rtx += 1
    sensors = max(len(nodes) - 1, 0)
    psw = sum(psw_last.values()) if psw_last else None
    return dict(nodes=len(nodes), net_counters=int(bool(psw_last)), psw_total=psw,
                psw_after_first=None if psw is None else max(psw - sensors, 0),
                full_log=full, rpl_parent_switch_lines=rpl_sw if full else None,
                tsch_queue_full_errors=cant_send if full else None,
                dao_max_rtx_repairs=dao_rtx if full else None,
                hs_ok=hs_i["ok"], hs_fail=hs_i["fail"])


def main():
    os.makedirs(OUT, exist_ok=True)
    rows = []
    for exp in EXPS:
        for d in sorted(glob.glob(os.path.join(RUNS, exp, "*tsch*"))):
            f = os.path.join(d, "COOJA.testlog")
            if os.path.exists(f):
                rows.append(dict(exp=exp, run=os.path.basename(d), **scan_run(f)))
    R = pd.DataFrame(rows)
    R.to_csv(os.path.join(OUT, "orchestra_impact_runs.csv"), index=False)
    g = R.groupby("exp", sort=False)
    S = pd.DataFrame({
        "tsch_runs": g.size(),
        "nodes": g.nodes.max(),
        "net_counters": g.net_counters.max(),
        "full_log": g.full_log.max(),
        "runs_with_switch_after_first": g.psw_after_first.apply(
            lambda s: int((s > 0).sum()) if s.notna().any() else None),
        "psw_after_first_mean": g.psw_after_first.mean(),
        "psw_after_first_max": g.psw_after_first.max(),
        "rpl_parent_switch_lines_mean": g.rpl_parent_switch_lines.mean(),
        "tsch_queue_full_errors_mean": g.tsch_queue_full_errors.mean(),
        "dao_max_rtx_repairs_mean": g.dao_max_rtx_repairs.mean(),
        "hs_ok": g.hs_ok.sum(),
        "hs_fail": g.hs_fail.sum(),
    }).reset_index()
    S.to_csv(os.path.join(OUT, "orchestra_impact_summary.csv"), index=False)
    print(S.round(2).to_string())


if __name__ == "__main__":
    main()
