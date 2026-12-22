#!/usr/bin/env python3
"""Per-phase event counters for Phase 4.5 mesh diagnosis runs (experiment Fdiag).

Reads full-mote-log Cooja traces of the mesh firmware built with PQCW_DIAG=1 and counts,
per measurement phase (warm, storm, cool), the RPL, 6LoWPAN and MAC events that explain
background-traffic loss during a re-keying storm:

  * IPv6 drops for lack of a default route (RPL parent lost),
  * RPL parent switches and significant rank updates,
  * RPL link-layer transmission outcomes (status 0 OK, 1 collision, 2 no ACK),
  * 6LoWPAN fragment transmissions and queue-buffer shortage,
  * background datagram loss (PQCW_DTX without a matching PQCW_DRX at the root).

Writes experiments/results/F_diag.csv (one row per run and phase).
"""
import collections
import csv
import glob
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS = os.path.join(ROOT, "logs", "runs", "Fdiag")
OUT = os.path.join(ROOT, "experiments", "results", "F_diag.csv")

PATTERNS = {
    "no_route_drop": re.compile(r"No next-hop found, dropping packet"),
    "parent_switch": re.compile(r"parent switch: "),
    "rank_update": re.compile(r"significant rank update"),
    "dis_rx": re.compile(r"received a DIS from"),
    "no_parent": re.compile(r"no parent, scheduling periodic DIS"),
    "local_repair": re.compile(r"local repair \("),
    "leave_dag": re.compile(r"leaving DAG|poison and leave|poisoning and leaving"),
    "global_repair": re.compile(r"global repair"),
    "frag_tx": re.compile(r"output: fragment \d+/\d+"),
    "qbuf_short": re.compile(r"not enough free bufs|could not allocate queuebuf"),
    "frag_tx_error": re.compile(r"error in fragment tx, dropping subsequent fragments"),
    "reass_drop": re.compile(r"reassembly: failed|reassembly context not found|"
                             r"failed to allocate new reassembly context"),
    "srh_fail": re.compile(r"impossible to add source routing header"),
    "tsch_queue_full": re.compile(r"! can't send packet to "),
    "tsch_leave": re.compile(r"leaving the network"),
}
TX_STATUS = re.compile(r"\[INFO: RPL\s*\] packet sent to \S+, status (\d+), tx (\d+), "
                       r"new link metric (\d+)")
# MRHOF rejects a neighbour as parent once its link metric exceeds 512 (ETX 4).
MAX_LINK_METRIC = 512
LINE = re.compile(r"^(\d+):(\d+):(.*)$")
PHASES = ("warm", "storm", "cool")


def phase_bounds(lines):
    """Phase start times (s) from the root's PQCW_PHASE markers: w, s, x, z."""
    t = {}
    for ts, _node, msg in lines:
        m = re.match(r"PQCW_PHASE p=\d+ tag=(\w)", msg)
        if m:
            t[m.group(1)] = ts
    return [("warm", t["w"], t["s"]), ("storm", t["s"], t["x"]), ("cool", t["x"], t["z"])]


def parse_run(path):
    lines = []
    with open(path, errors="replace") as f:
        for raw in f:
            m = LINE.match(raw.rstrip("\n"))
            if m:
                lines.append((int(m.group(1)) / 1e6, int(m.group(2)), m.group(3)))
    bounds = phase_bounds(lines)

    def phase_of(ts):
        for name, lo, hi in bounds:
            if lo <= ts < hi:
                return name
        return None

    cnt = {p: collections.Counter() for p in PHASES}
    dtx, drx = {}, set()
    for ts, node, msg in lines:
        p = phase_of(ts)
        if msg.startswith("PQCW_DTX"):
            dtx[(node, int(re.search(r"seq=(\d+)", msg).group(1)))] = (p, ts)
            continue
        if msg.startswith("PQCW_DRX"):
            kv = dict(re.findall(r"(\w+)=(\d+)", msg))
            drx.add((int(kv["src"]), int(kv["seq"])))
            continue
        if p is None:
            continue
        for key, rx in PATTERNS.items():
            if rx.search(msg):
                cnt[p][key] += 1
                if key == "no_route_drop":
                    cnt[p]["no_route_nodes_" + str(node)] += 1
        m = TX_STATUS.search(msg)
        if m:
            cnt[p]["mac_tx_status_" + m.group(1)] += 1
            cnt[p]["mac_tx_attempts"] += int(m.group(2))
            cnt[p]["link_metric_over_max"] += int(m.group(3)) > MAX_LINK_METRIC
    # A lost background datagram is attributed to a missing route at its source when the
    # source logged "No next-hop found" in the same millisecond as PQCW_DTX.
    noroute = collections.defaultdict(set)
    for ts, node, msg in lines:
        if PATTERNS["no_route_drop"].search(msg):
            noroute[node].add(round(ts * 1000))
    for key, (p, ts) in dtx.items():
        if p:
            cnt[p]["bg_sent"] += 1
            if key not in drx:
                cnt[p]["bg_lost"] += 1
                cnt[p]["bg_lost_noroute_src"] += round(ts * 1000) in noroute[key[0]]
    rows = []
    run = os.path.basename(os.path.dirname(path))
    for name, lo, hi in bounds:
        c = cnt[name]
        sent = c["mac_tx_status_0"] + c["mac_tx_status_1"] + c["mac_tx_status_2"]
        rows.append(dict(
            run=run, phase=name, duration_s=round(hi - lo, 1),
            bg_sent=c["bg_sent"], bg_lost=c["bg_lost"],
            bg_lost_noroute_src=c["bg_lost_noroute_src"],
            no_route_drop=c["no_route_drop"],
            no_route_nodes=sum(1 for k in c if k.startswith("no_route_nodes_")),
            parent_switch=c["parent_switch"], rank_update=c["rank_update"], dis_rx=c["dis_rx"],
            no_parent=c["no_parent"], local_repair=c["local_repair"],
            leave_dag=c["leave_dag"], global_repair=c["global_repair"],
            mac_tx_ok=c["mac_tx_status_0"], mac_tx_collision=c["mac_tx_status_1"],
            mac_tx_noack=c["mac_tx_status_2"],
            mac_noack_pct=round(100 * c["mac_tx_status_2"] / sent, 1) if sent else "",
            mac_tx_per_frame=round(c["mac_tx_attempts"] / sent, 2) if sent else "",
            link_metric_over_max=c["link_metric_over_max"],
            frag_tx=c["frag_tx"], qbuf_short=c["qbuf_short"],
            frag_tx_error=c["frag_tx_error"], reass_drop=c["reass_drop"],
            srh_fail=c["srh_fail"], tsch_queue_full=c["tsch_queue_full"],
            tsch_leave=c["tsch_leave"]))
    return rows


def main():
    rows = []
    for path in sorted(glob.glob(os.path.join(RUNS, "*", "COOJA.testlog"))):
        if os.path.exists(os.path.join(os.path.dirname(path), "result.txt")):
            rows += parse_run(path)
    with open(OUT, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
