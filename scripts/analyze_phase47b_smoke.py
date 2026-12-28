#!/usr/bin/env python3
"""Phase 4.7b Stage 1 smoke test (experiment J0, seed 1): raw table, no comparison.

For every run (chain 3 / 5 hops x RX 1.00 / 0.85 and the 20-node TSCH storm;
(c) kem_auth_pqfrag and (d) full_adaptive [+ admission in the storm];
BURST 0, BURST 8 and ephemeral cells), from logs/runs/J0/<run>/COOJA.testlog:

- completion, HSR, median / p95 handshake latency (raw, one seed);
- 6LoWPAN buffer drops ("not enough free bufs") at the root and elsewhere;
- coincidences: ephemeral cells lost to / winning over Orchestra cells, EB-guard
  skips (pqcw-eph.c, PQCW_EPU); burst slots overlapping Orchestra cells
  (pqcw-burst-probe.c, PQCW_BST);
- own unicast Rx cell taken: NOACKs whose destination's own Orchestra unicast
  Rx cell was replaced in that ASN (burst: PQCW_BSK, ephemeral: PQCW_RXL by=3),
  as in docs/RESULTS.md Section 15.4.2;
- same-slot interference (docs/ARCHITECTURE.md Section 2.6.4): NOACK ratio of
  Orchestra unicast attempts (PQCW_UA, sf 1/2, not a burst continuation) in an
  ASN with an ephemeral (sf 3) or burst-continuation transmission on the same
  physical channel by a third node within the interference range of the
  attempt's destination (range read from the run's sim.csc), against the
  NOACK ratio of the other attempts of the same senders;
- radio on time (TX + listen) of the root and of the relays;
- time-source losses and the maximum time since the last synchronisation;
- leak check (ephemeral runs): live records, installed cells and
  ephemeral-bound queued frames at the final tag z on every node, and record
  conservation (installs = freed + live);
- counter consistency checks.

- repeated coincidence (Section 2.6.7): exposures of the same (interfering
  transmitter, exposed third-node sender) pair in consecutive 17-slot
  slotframes (ASN // 17);
- storm diagnosis (J1, PQCW_EPR / PQCW_EPF lines): hop transfers that got
  ephemeral cells, confirmation datagram, transfers kept on Orchestra by a
  full record table, and the share of ephemeral Tx opportunities lost to
  EB / unicast / common cells.

Usage: analyze_phase47b_smoke.py [J0|J1] [--repeat-only]
Outputs: experiments/results/phase4_7b/<EXP>_handshakes.csv, <EXP>_smoke_runs.csv,
<EXP>_smoke_nodes.csv, J1_smoke_diag.csv; --repeat-only writes only
<EXP>_repeat_collisions.csv (used for J0, whose CSVs are kept unchanged).
No statistics: one seed per cell.
"""
import math
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import defaultdict

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze_phase45 as p45  # noqa: E402
import analyze_results as ar  # noqa: E402
import run_experiments as rx  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "experiments", "results", "phase4_7b")
EXP = next((a for a in sys.argv[1:] if not a.startswith("-")), "J0")
RUNS = os.path.join(ROOT, "logs", "runs", EXP)
SF_L = 17  # ephemeral slotframe / Orchestra unicast period
KV = re.compile(r"(\w+)=([\w.-]+)")
LOWPAN = "[WARN: 6LoWPAN   ] output: dropping packet"
MAC_NOACK = 2


def write(df, name):
    os.makedirs(OUT, exist_ok=True)
    df.to_csv(os.path.join(OUT, name), index=False)
    print("wrote", os.path.relpath(os.path.join(OUT, name), ROOT), len(df))


def mode_of(name):
    m = re.search(r"(?:^|_)(b0|b8|eph)(?:nx)?(?:_|$)", name)
    return m.group(1)


def nbr_excl_of(name):
    """1 for the J2 runs with the neighbour Rx exclusion ('_ephnx_'; flag
    PQCW_EPH_NBR_EXCL of commit 45e8e51, removed, docs/ARCHITECTURE.md 2.6.8)."""
    return int("_ephnx_" in name)


def csc_geometry(path):
    """Mote positions {id: (x, y)} and the UDGM interference range."""
    t = ET.parse(path).getroot()
    rng = float(t.find(".//radiomedium/interference_range").text)
    pos = {}
    for mote in t.iter("mote"):
        xy, mid = None, None
        for ic in mote.iter("interface_config"):
            p = ic.find("pos")
            if p is not None:
                xy = (float(p.get("x")), float(p.get("y")))
            i = ic.find("id")
            if i is not None:
                mid = int(i.text)
        if xy is not None and mid is not None:
            pos[mid] = xy
    return pos, rng


def read_log(path):
    """Tags (first time per tag), per-(node, tag) kv of the counter lines, and
    event lists."""
    tags = {}
    tagged = defaultdict(dict)   # (prefix, node, tag[, side]) -> kv
    ua, nak, bsk, rxl, lowpan, tsd, epr, epf = [], [], [], [], [], [], [], []
    for line in open(path, errors="replace"):
        p = line.rstrip("\n").split(":", 2)
        if len(p) < 3 or not p[0].isdigit():
            continue
        t, nid, msg = int(p[0]), int(p[1]), p[2]
        if msg.startswith("PQCW_UA "):
            kv = dict(KV.findall(msg))
            # matched by physical channel: a burst continuation keeps the
            # previous slot's channel (IEEE 802.15.4-2015)
            ua.append((t, nid, int(kv["dst"]), int(kv["asn"]), int(kv["ch"]), int(kv["sf"]),
                       int(kv["b"]), int(kv["st"]), int(kv["cls"])))
        elif msg.startswith("PQCW_NAK "):
            kv = dict(KV.findall(msg))
            nak.append((t, nid, int(kv["dst"]), int(kv["cls"]), int(kv["asn"])))
        elif msg.startswith("PQCW_BSK "):
            kv = dict(KV.findall(msg))
            bsk.append((t, nid, int(kv["asn"])))
        elif msg.startswith("PQCW_RXL "):
            kv = dict(KV.findall(msg))
            rxl.append((t, nid, int(kv["asn"]), int(kv["by"])))
        elif msg.startswith("PQCW_EPR "):
            kv = {k: int(v) for k, v in KV.findall(msg)}
            kv["t"] = t
            epr.append(kv)
        elif msg.startswith("PQCW_EPF "):
            kv = {k: int(v) for k, v in KV.findall(msg)}
            kv["t"] = t
            epf.append(kv)
        elif msg.startswith(LOWPAN):
            lowpan.append((t, nid))
        elif msg.startswith("PQCW_TSD "):
            kv = dict(KV.findall(msg))
            tsd.append((t, nid, int(kv.get("sync_age", 0))))
        elif msg.startswith(("PQCW_TM ", "PQCW_QP ", "PQCW_EPH ", "PQCW_EPU ", "PQCW_BST ",
                             "PQCW_NET ", "PQCW_PHASE")):
            kv = dict(KV.findall(msg))
            pre = msg.split(" ", 1)[0]
            tag = kv.get("tag")
            if pre == "PQCW_PHASE":
                tags.setdefault(tag, t)
                continue
            if pre == "PQCW_TM":
                kv["t_us"] = t
                tags.setdefault(tag, t)
            key = (pre, nid, tag) + ((kv["side"],) if pre == "PQCW_BST" else ())
            tagged[key] = kv
    return dict(tags=tags, tagged=tagged, ua=ua, nak=nak, bsk=bsk, rxl=rxl, lowpan=lowpan,
                tsd=tsd, epr=epr, epf=epf)


def kvint(kv, k, default=0):
    try:
        return int(kv.get(k, default))
    except (TypeError, ValueError):
        return default


def interference(L, pos, rng, t0, t1):
    """Same-slot interference metric over [t0, t1]."""
    src = defaultdict(list)
    for t, nid, dst, asn, co, sf, b, st, cls in L["ua"]:
        if t0 <= t <= t1 and (sf == 3 or b == 1):
            src[(asn, co)].append(nid)
    exp_n = exp_nak = 0
    base = defaultdict(lambda: [0, 0])
    exposed_senders = set()
    pairs = set()   # (interfering transmitter, exposed sender, slotframe)
    pairs_nak = set()
    for t, nid, dst, asn, co, sf, b, st, cls in L["ua"]:
        if not (t0 <= t <= t1) or sf not in (1, 2) or b == 1:
            continue
        hit = False
        for y in src.get((asn, co), ()):
            if y in (nid, dst) or y not in pos or dst not in pos:
                continue
            if math.dist(pos[y], pos[dst]) <= rng:
                hit = True
                pairs.add((y, nid, asn // SF_L))
                if st == MAC_NOACK:
                    pairs_nak.add((y, nid, asn // SF_L))
        if hit:
            exp_n += 1
            exp_nak += st == MAC_NOACK
            exposed_senders.add(nid)
        else:
            base[nid][0] += 1
            base[nid][1] += st == MAC_NOACK
    bn = sum(base[s][0] for s in exposed_senders)
    bk = sum(base[s][1] for s in exposed_senders)
    n_src = sum(len(v) for v in src.values())
    rep_n = sum(1 for (y, v, n) in pairs if (y, v, n - 1) in pairs)
    rep_k = sum(1 for (y, v, n) in pairs_nak if (y, v, n - 1) in pairs_nak)
    return dict(src_tx=n_src, exposed_att=exp_n, exposed_noack=exp_nak,
                exposed_pair_sf=len(pairs), exposed_pairs=len({(y, v) for y, v, n in pairs}),
                repeat_next_sf=rep_n,
                repeat_next_sf_pct=100 * rep_n / len(pairs) if pairs else np.nan,
                noack_pair_sf=len(pairs_nak), noack_repeat_next_sf=rep_k,
                exposed_noack_pct=100 * exp_nak / exp_n if exp_n else np.nan,
                base_att=bn, base_noack=bk, base_noack_pct=100 * bk / bn if bn else np.nan)


def own_rx_taken(L, mode, t0, t1):
    if mode == "b8":
        taken = {(nid, asn) for t, nid, asn in L["bsk"] if t0 <= t <= t1}
    elif mode == "eph":
        taken = {(nid, asn) for t, nid, asn, by in L["rxl"] if t0 <= t <= t1 and by == 3}
    else:
        taken = set()
    naks = [x for x in L["nak"] if t0 <= x[0] <= t1]
    return len(taken), sum(1 for t, nid, dst, c, asn in naks if (dst, asn) in taken), len(naks)


def radio_ms(tg, nid, a, z):
    ka, kz = tg.get(("PQCW_TM", nid, a)), tg.get(("PQCW_TM", nid, z))
    if ka is None or kz is None:
        return np.nan, np.nan
    on = (kvint(kz, "e_tx_us") + kvint(kz, "e_listen_us")
          - kvint(ka, "e_tx_us") - kvint(ka, "e_listen_us")) / 1000
    dt = (int(kz["t_us"]) - int(ka["t_us"])) / 1000
    return on, 100 * on / dt if dt > 0 else np.nan


def eph_checks(tg, nodes, ztag, ua, t1):
    """Leak check and counter consistency of an ephemeral run."""
    res = dict(eph_live_end=0, eph_cells_end=0, eph_qeph_end=0, eph_nodes_checked=0)
    bad = []
    sums = defaultdict(int)
    ua_eph = defaultdict(int)
    for t, nid, dst, asn, co, sf, b, st, cls in ua:
        if sf == 3 and t <= t1:
            ua_eph[nid] += 1
    for n in nodes:
        e = tg.get(("PQCW_EPH", n, ztag))
        u = tg.get(("PQCW_EPU", n, ztag))
        if e is None or u is None:
            bad.append(f"no_eph_line_n{n}")
            continue
        res["eph_nodes_checked"] += 1
        res["eph_live_end"] += kvint(e, "live")
        res["eph_cells_end"] += kvint(e, "cells")
        res["eph_qeph_end"] += kvint(e, "qeph")
        for k in ("inst_tx", "inst_rx", "freed", "confirms", "unconfirms", "cells_short",
                  "res_full", "drain_done", "drain_flush", "rel_ok", "rel_idle", "rel_max",
                  "rel_path", "rel_leave", "rel_newer", "rel_fail", "rel_last", "rel_pidle", "rel_noack"):
            sums[k] += kvint(e, k)
        for k in ("bound", "orch", "tx_occ", "rx_occ", "att", "att_ok", "att_noack",
                  "lost_eb_tx", "lost_eb_rx", "lost_uc_tx", "lost_uc_rx", "lost_cm_tx",
                  "lost_cm_rx", "won_eb_tx", "won_eb_rx", "won_uc_tx", "won_uc_rx", "won_cm_tx",
                  "won_cm_rx", "guard_skips", "ucrx_lost_eph", "add_fail", "rm_fail",
                  "orphan_cells", "orphan_flush", "meta_start", "meta_done", "meta_failed",
                  "pace_n", "pace_sum_ms", "pace_max_ms", "path_parent", "path_nbr", "leaves",
                  "opp", "opp_f", "lost_f_eb", "lost_f_uc", "lost_f_cm", "guard_f", "rot_idle",
                  "ls_eph_ok", "ls_eph_skip", "ls_eph_noack_tx", "noack_stops", "rebind",
                  "rebind_wait", "nbr_excl"):
            sums[k] += kvint(u, k)
        if kvint(e, "inst_tx") + kvint(e, "inst_rx") != kvint(e, "freed") + kvint(e, "live"):
            bad.append(f"conservation_n{n}")
        if kvint(e, "cells") != kvint(e, "wanted"):
            bad.append(f"cells!=wanted_n{n}")
        if kvint(u, "att_ok") + kvint(u, "att_noack") > kvint(u, "att"):
            bad.append(f"att_split_n{n}")
        if kvint(u, "att_ok") > kvint(u, "bound"):
            bad.append(f"att_ok>bound_n{n}")
        if kvint(u, "att") != ua_eph.get(n, 0):
            bad.append(f"att!=ua_n{n}({kvint(u, 'att')}/{ua_eph.get(n, 0)})")
        if kvint(u, "meta_done") + kvint(u, "meta_failed") > kvint(u, "meta_start"):
            bad.append(f"meta_n{n}")
        if kvint(u, "bound") > 0 and kvint(e, "confirms") == 0:
            bad.append(f"bound_wo_confirm_n{n}")
    res.update({f"eph_{k}": v for k, v in sums.items()})
    res["leak"] = int(res["eph_live_end"] + res["eph_cells_end"] + res["eph_qeph_end"] > 0)
    res["checks_failed"] = ";".join(bad)
    return res


def eph_diag(L, t0, t1):
    """Storm diagnosis from the per-record lines (PQCW_EPR) and table-full
    refusals (PQCW_EPF) in [t0, t1]: hop transfer = (node, src, sid, msg, next)."""
    tx = [r for r in L["epr"] if r["role"] == 1 and t0 <= r["t"] <= t1]
    rx_ = [r for r in L["epr"] if r["role"] == 2 and t0 <= r["t"] <= t1]
    ref = [r for r in L["epf"] if t0 <= r["t"] <= t1]
    hk = lambda r: (r["id"], r["src"], r["sid"], r["msg"], r["next"])  # noqa: E731
    with_rec = {hk(r) for r in tx}
    refused = {hk(r) for r in ref if r["role"] == 1}
    cells = {hk(r) for r in tx if r["cand"] > 0}
    conf = {hk(r) for r in tx if r["conf"]}
    used = {hk(r) for r in tx if r["bnd"] > 0}
    e2e_all = {(r["src"], r["sid"], r["msg"]) for r in tx + [x for x in ref if x["role"] == 1]}
    e2e_used = {(r["src"], r["sid"], r["msg"]) for r in tx if r["bnd"] > 0}
    out = dict(
        d_hop_transfers=len(with_rec | refused), d_with_record=len(with_rec),
        d_with_cells=len(cells), d_confirmed=len(conf), d_used=len(used),
        d_refused_full_only=len(refused - with_rec), d_refused_full_partly=len(refused & with_rec),
        d_rx_refused_full=len({(r["id"], r["src"], r["sid"], r["msg"]) for r in ref
                               if r["role"] == 2}),
        d_tx_records=len(tx), d_rx_records=len(rx_),
        d_rec_conf_dg1=sum(1 for r in tx if r["conf"] and r["dgc"] == 1),
        d_rec_conf_dg2=sum(1 for r in tx if r["conf"] and r["dgc"] == 2),
        d_rec_conf_dg3p=sum(1 for r in tx if r["conf"] and r["dgc"] >= 3),
        d_rec_noconf_1dg=sum(1 for r in tx if not r["conf"] and r["ndg"] <= 1),
        d_rec_noconf_2dgp=sum(1 for r in tx if not r["conf"] and r["ndg"] >= 2),
        d_rec_cand_le4=sum(1 for r in tx if 0 < r["cand"] <= 4),
        d_rec_cand_gt4=sum(1 for r in tx if r["cand"] > 4),
        d_rec_cand0=sum(1 for r in tx if r["cand"] == 0),
        d_e2e_transfers=len(e2e_all), d_e2e_used=len(e2e_used))
    for c, nm in enumerate(("ok", "idle", "max", "path", "leave", "newer", "fail", "last",
                            "pidle", "noack")):
        out[f"d_tx_end_{nm}"] = sum(1 for r in tx if r["cause"] == c)
        out[f"d_rx_end_{nm}"] = sum(1 for r in rx_ if r["cause"] == c)
    return out


def opp_pct(row):
    """Share of ephemeral Tx opportunities lost (all / with a bound frame queued)."""
    o, of = row.get("eph_opp", 0), row.get("eph_opp_f", 0)
    out = {}
    for h in ("eb", "uc", "cm"):
        out[f"opp_lost_{h}_pct"] = 100 * row.get(f"eph_lost_{h}_tx", 0) / o if o else np.nan
        out[f"oppf_lost_{h}_pct"] = 100 * row.get(f"eph_lost_f_{h}", 0) / of if of else np.nan
    out["opp_guard_pct"] = 100 * row.get("eph_guard_skips", 0) / o if o else np.nan
    out["oppf_guard_pct"] = 100 * row.get("eph_guard_f", 0) / of if of else np.nan
    return out


def bst_sum(tg, nodes, a, z):
    out = defaultdict(int)
    for n in nodes:
        for side in ("tx", "rx"):
            ka, kz = tg.get(("PQCW_BST", n, a, side)), tg.get(("PQCW_BST", n, z, side))
            if kz is None:
                continue
            for k, v in kz.items():
                if k in ("id", "tag", "side") or not str(v).isdigit():
                    continue
                out[f"burst_{side}_{k}"] += int(v) - (kvint(ka, k) if ka else 0)
    return dict(out)


# --------------------------------------------------------------------------
def chain():
    old_res, old_ar = rx.RES_DIR, ar.RES
    rx.RES_DIR, ar.RES = OUT, OUT
    try:
        rx.parse(EXP)
    finally:
        rx.RES_DIR, ar.RES = old_res, old_ar
    H = pd.read_csv(os.path.join(OUT, f"{EXP}_handshakes.csv"))
    H = H[H.scen != "storm"].copy()
    Rr = pd.read_csv(os.path.join(OUT, f"{EXP}_runs.csv"))
    write(Rr[Rr.scen != "storm"], f"{EXP}_runs.csv")
    H["mode"] = H.scen
    write(H, f"{EXP}_handshakes.csv")
    rows, nrows = [], []
    for name, g in H.groupby("name"):
        hops = int(g.hops.iloc[0])
        d = os.path.join(RUNS, name)
        L = read_log(os.path.join(d, "COOJA.testlog"))
        pos, rng = csc_geometry(os.path.join(d, "sim.csc"))
        tg, tags = L["tags"], L["tagged"]
        seqs = sorted(g.seq.astype(int))
        a, z = f"b{seqs[0]}", f"e{seqs[-1]}"
        t0, t1 = L["tags"].get(a, 0), L["tags"].get("z", L["tags"].get(z, 10 ** 15))
        nodes = list(range(1, hops + 2))
        ok = g[g.success == 1]
        lat = pd.to_numeric(ok.lat_ms, errors="coerce").dropna()
        row = dict(topology=f"chain{hops}", prr=g.prr.iloc[0], system=g.system.iloc[0],
                   mode=g["mode"].iloc[0], run=name, seed=int(g.seed.iloc[0]), nbr_excl=0,
                   completed=int(str(g.run_result.iloc[0]).startswith("OK")),
                   handshakes=len(g), successes=len(ok), hsr_pct=100 * len(ok) / len(g),
                   lat_med_s=lat.median() / 1000 if len(lat) else np.nan,
                   lat_p95_s=np.percentile(lat, 95) / 1000 if len(lat) else np.nan,
                   lowpan_drop_root=sum(1 for t, n in L["lowpan"] if n == 1 and t0 <= t <= t1),
                   lowpan_drop_relays=sum(1 for t, n in L["lowpan"]
                                          if 1 < n <= hops and t0 <= t <= t1),
                   interference_range_m=rng)
        row.update(common(L, tags, nodes, row["mode"], a, z, t0, t1, pos, rng,
                          relays=list(range(2, hops + 1))))
        rows.append(row)
        nrows += node_rows(L, tags, nodes, row, a, z)
    return rows, nrows


def common(L, tags, nodes, mode, a, z, t0, t1, pos, rng, relays):
    row = {}
    on_r, pct_r = radio_ms(tags, 1, a, z)
    rel = [radio_ms(tags, n, a, z) for n in relays]
    row.update(radio_on_root_ms=on_r, radio_on_root_pct=pct_r,
               radio_on_relay_mean_ms=np.nanmean([x[0] for x in rel]) if rel else np.nan,
               radio_on_relay_mean_pct=np.nanmean([x[1] for x in rel]) if rel else np.nan)
    tl = 0
    for n in nodes:
        qa, qz = tags.get(("PQCW_QP ", n, a)), tags.get(("PQCW_QP ", n, z))
        qa = qa or tags.get(("PQCW_QP", n, a))
        qz = qz or tags.get(("PQCW_QP", n, z))
        if qa and qz:
            tl += kvint(qz, "ts_loss") - kvint(qa, "ts_loss")
    row["ts_loss"] = tl
    st = [s for t, n, s in L["tsd"] if t0 <= t <= t1]
    row["sync_age_max_s"] = max(st) if st else np.nan
    n_taken, hit, n_nak = own_rx_taken(L, mode, t0, t1)
    row.update(own_rx_cells_taken=n_taken, nak_total=n_nak, nak_on_taken_own_rx=hit)
    row.update(interference(L, pos, rng, t0, t1))
    row.update(bst_sum(tags, nodes, a, z))
    if mode == "eph":
        row.update(eph_checks(tags, nodes, "z", L["ua"], t1))
        row.update(opp_pct(row))
        if L["epr"] or L["epf"]:
            row.update(eph_diag(L, t0, t1))
    return row


def node_rows(L, tags, nodes, run_row, a, z):
    out = []
    for n in nodes:
        on, pct = radio_ms(tags, n, a, z)
        r = dict(run=run_row["run"], topology=run_row["topology"], mode=run_row["mode"],
                 system=run_row["system"], node=n, radio_on_ms=on, radio_on_pct=pct)
        e, u = tags.get(("PQCW_EPH", n, "z")), tags.get(("PQCW_EPU", n, "z"))
        for src, pre in ((e, "eph_"), (u, "epu_")):
            if src:
                for k, v in src.items():
                    if k not in ("id", "tag") and str(v).isdigit():
                        r[pre + k] = int(v)
        out.append(r)
    return out


def storm():
    names = sorted(x for x in os.listdir(RUNS) if x.startswith("storm_")
                   and os.path.exists(os.path.join(RUNS, x, "result.txt")))
    if not names:
        return [], []
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, EXP))
        for x in names:
            os.symlink(os.path.join(RUNS, x), os.path.join(tmp, EXP, x))
        old_runs, old_res = p45.RUNS, p45.RES
        p45.RUNS, p45.RES = tmp, tmp
        try:
            N, R = p45.parse_mesh(EXP)
        finally:
            p45.RUNS, p45.RES = old_runs, old_res
    rows, nrows = [], []
    depth = p45.mesh_depth()
    for name in names:
        d = os.path.join(RUNS, name)
        L = read_log(os.path.join(d, "COOJA.testlog"))
        pos, rng = csc_geometry(os.path.join(d, "sim.csc"))
        tags = L["tagged"]
        nn = N[N.run == name]
        rr = R[R.run == name].iloc[0]
        ok = nn[nn.success == 1]
        lat = pd.to_numeric(ok.lat_ms, errors="coerce").dropna()
        mode = mode_of(name)
        t_s, t_x, t_z = (L["tags"].get(k) for k in ("s", "x", "z"))

        hop1 = [n for n in range(2, 21) if depth.get(n) == 1]
        row = dict(topology="storm20", prr=rx.MESH_RX, system=rr.system, mode=mode, run=name,
                   seed=int(re.search(r"_s(\d+)$", name).group(1)), nbr_excl=nbr_excl_of(name),
                   completed=int(open(os.path.join(d, "result.txt")).read().startswith("OK")),
                   handshakes=len(nn), successes=len(ok),
                   hsr_pct=100 * len(ok) / len(nn) if len(nn) else np.nan,
                   lat_med_s=lat.median() / 1000 if len(lat) else np.nan,
                   lat_p95_s=np.percentile(lat, 95) / 1000 if len(lat) else np.nan,
                   pdr_storm=rr.get("pdr_storm", np.nan), pdr_cool=rr.get("pdr_cool", np.nan),
                   lowpan_drop_root=sum(1 for t, n in L["lowpan"] if n == 1 and t_s <= t <= t_x),
                   lowpan_drop_relays=sum(1 for t, n in L["lowpan"] if n in hop1
                                          and t_s <= t <= t_x),
                   lowpan_drop_all=sum(1 for t, n in L["lowpan"] if t_s <= t <= t_x),
                   interference_range_m=rng, relays="hop1")
        row.update(common(L, tags, list(range(1, 21)), mode, "s", "x", t_s, t_x, pos, rng,
                          relays=hop1))
        # leak check at the final tag z (after the 600 s recovery window)
        if mode == "eph":
            z = eph_checks(tags, list(range(1, 21)), "z", L["ua"], t_z)
            row.update({k: v for k, v in z.items() if k in ("eph_live_end", "eph_cells_end",
                                                         "eph_qeph_end", "leak",
                                                         "checks_failed",
                                                         "eph_nodes_checked")})
            if L["epr"] or L["epf"]:
                # records of the storm: start of the storm to the final tag z
                row.update(eph_diag(L, t_s, t_z))
        rows.append(row)
        nrows += node_rows(L, tags, list(range(1, 21)), row, "s", "x")
    return rows, nrows


def repeat_only():
    """Repeated-coincidence metric of an existing run set, written to its own
    CSV (the run set's other CSVs stay unchanged)."""
    H = pd.read_csv(os.path.join(OUT, f"{EXP}_handshakes.csv"))
    rows = []
    for name, g in H.groupby("name"):
        d = os.path.join(RUNS, name)
        L = read_log(os.path.join(d, "COOJA.testlog"))
        pos, rng = csc_geometry(os.path.join(d, "sim.csc"))
        seqs = sorted(g.seq.astype(int))
        t0 = L["tags"].get(f"b{seqs[0]}", 0)
        t1 = L["tags"].get("z", L["tags"].get(f"e{seqs[-1]}", 10 ** 15))
        rows.append(dict(topology=f"chain{int(g.hops.iloc[0])}", prr=g.prr.iloc[0],
                         system=g.system.iloc[0], mode=g.scen.iloc[0], run=name,
                         **interference(L, pos, rng, t0, t1)))
    for name in sorted(x for x in os.listdir(RUNS) if x.startswith("storm_")):
        d = os.path.join(RUNS, name)
        L = read_log(os.path.join(d, "COOJA.testlog"))
        pos, rng = csc_geometry(os.path.join(d, "sim.csc"))
        rows.append(dict(topology="storm20", prr=rx.MESH_RX,
                         system=name.split("_tsch_")[0][len("storm_"):], mode=mode_of(name),
                         run=name, **interference(L, pos, rng, L["tags"]["s"], L["tags"]["x"])))
    write(pd.DataFrame(rows), f"{EXP}_repeat_collisions.csv")


def main():
    if "--repeat-only" in sys.argv:
        repeat_only()
        return
    rows, nrows = chain()
    r2, n2 = storm()
    S = pd.DataFrame(rows + r2)
    order = {"b0": 0, "b8": 1, "eph": 2}
    S["o"] = S["mode"].map(order)
    S = S.sort_values(["topology", "prr", "system", "o", "nbr_excl", "seed"],
                      ascending=[True, False, True, True, True, True])
    S = S.drop(columns="o")
    write(S, f"{EXP}_smoke_runs.csv")
    write(pd.DataFrame(nrows + n2), f"{EXP}_smoke_nodes.csv")


if __name__ == "__main__":
    main()
