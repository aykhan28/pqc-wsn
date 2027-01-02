#!/usr/bin/env python3
"""Phase 4.8b Step 3: 1-seed smoke test (8 Cooja runs) and K1 matrix plan.

Smoke matrix (seed 1, 8 runs total):
  - Chain 3 hops, RX 100 %, TSCH BURST 0 (PQCW_FIX47=1):
      classical, hybrid, baseline_sig (a), kem_auth_pqfrag (c)
  - 20-node mesh storm, RX 90 % (MESH_RX), TSCH BURST 8 (PQCW_FIX47=1, 600 s cool):
      classical, hybrid, baseline_sig (a), kem_auth_pqfrag (c)

Outputs (all under experiments/results/phase4_8/):
  - K0_smoke_summary.csv
  - K0_smoke_handshakes.csv
  - K1_matrix_plan.csv

Usage:
  python3 scripts/run_phase48b_smoke.py build
  python3 scripts/run_phase48b_smoke.py run [--workers 2]
  python3 scripts/run_phase48b_smoke.py parse
"""
import argparse
import collections
import concurrent.futures
import csv
import math
import os
import re
import statistics
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_experiments as rx  # noqa: E402

# Energy model constants (identical to scripts/analyze_results.py, nRF52840 3 V):
P_TX_MW, P_RX_MW, P_CPU_MW = 14.4, 13.8, 10.0
F_CPU = 64e6
US_PER_BYTE = 32.0
PHY_OVERHEAD = 8  # SHR 5 + PHR 1 + FCS 2

ROOT = rx.ROOT
FW_DIR = rx.FW_DIR
RUNS_DIR = os.path.join(ROOT, "logs", "runs", "K0")
OUT_DIR = os.path.join(ROOT, "experiments", "results", "phase4_8")
BUILD_LOG = os.path.join(ROOT, "logs", "fw_build_K0.log")
STATUS_LOG = os.path.join(ROOT, "logs", "run_K0.status")

SYSTEMS = ["classical", "hybrid", "baseline_sig", "kem_auth_pqfrag"]
LABELS = {
    "classical": "classical (X25519+Ed25519)",
    "hybrid": "hybrid (X25519+ML-KEM-512)",
    "baseline_sig": "(a) baseline_sig (ML-KEM-512+ML-DSA-44)",
    "kem_auth_pqfrag": "(c) kem_auth_pqfrag (ML-KEM-512)",
}
DGRAM = {"classical": 0, "hybrid": 0, "baseline_sig": 1152, "kem_auth_pqfrag": 0}
CAL_NOTE = ("lower_bound_quoted_m4_asm: pqm4 m4fstack/m4f (3d30868) + "
            "Fujii-Aranha LATINCRYPT2017 Table2; firmware compiles portable C")


def fw_path(system, storm):
    tag = "mesh_b8" if storm else "chain_b0"
    return os.path.join(FW_DIR, f"k0_{system}_tsch_{tag}.cooja")


def do_build():
    os.makedirs(FW_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(BUILD_LOG), exist_ok=True)
    node = os.path.join(ROOT, "src", "node")
    warn_total = 0
    with open(BUILD_LOG, "w") as log:
        for storm in (0, 1):
            for s in SYSTEMS:
                subprocess.run(["make", "TARGET=cooja", "clean"], cwd=node, stdout=log, stderr=log)
                cmd = [
                    "make", "-j8", "TARGET=cooja", "pqc-node.cooja",
                    f"PQCW_CFG={s}", "PQCW_MAC=tsch", "PQCW_QBUF=fair",
                    "PQCW_DIAG=0", "PQCW_FIX47=1",
                    f"PQCW_BURST={8 if storm else 0}",
                ]
                if DGRAM[s]:
                    cmd.append(f"PQCW_RAW_DGRAM={DGRAM[s]}")
                if storm:
                    cmd.append("PQCW_MESH=1")
                log.write(f"\n=== BUILD {s} storm={storm}: {' '.join(cmd)} ===\n")
                log.flush()
                r = subprocess.run(cmd, cwd=node, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                log.write(r.stdout)
                log.flush()
                if r.returncode != 0:
                    sys.exit(f"firmware build failed: {s} storm={storm} (see {BUILD_LOG})")
                nwarn = len(re.findall(r":\s*warning:", r.stdout))
                warn_total += nwarn
                dst = fw_path(s, storm)
                os.replace(os.path.join(node, "build", "cooja", "pqc-node.cooja"), dst)
                print(f"built {os.path.relpath(dst, ROOT)} (warnings={nwarn})", flush=True)
    print(f"BUILD DONE: 8/8 firmware images, total_warnings={warn_total}", flush=True)
    if warn_total != 0:
        sys.exit(f"ERROR: expected 0 compiler warnings, got {warn_total} (see {BUILD_LOG})")


def smoke_jobs():
    jobs = []
    # 4 chain runs: 3 hops, RX 100%, TSCH B0, seed 1
    for s in SYSTEMS:
        jobs.append(dict(
            name=f"chain3_p100_{s}_tsch_b0_s1",
            kind="chain",
            system=s,
            mac="tsch",
            burst=0,
            hops=3,
            prr=1.0,
            seed=1,
            fw=fw_path(s, 0),
            heap="512M",
            wall=rx.WALL_TIMEOUT_S,
        ))
    # 4 storm runs: 20-node mesh, RX 90%, TSCH B8, 600 s cool-down, seed 1
    win = rx.MESH_WINDOWS["tsch"]["storm"]
    mt = rx.mesh_timing("tsch", win, 0, rx.HDIAG_COOL_S)
    for s in SYSTEMS:
        jobs.append(dict(
            name=f"storm20_{s}_tsch_b8_s1",
            kind="storm",
            system=s,
            mac="tsch",
            burst=8,
            hops=0,
            prr=rx.MESH_RX,
            seed=1,
            fw=fw_path(s, 1),
            heap="768M",
            wall=rx.MESH_WALL_S["tsch"],
            window=win,
            cool=rx.HDIAG_COOL_S,
            timeout=mt["timeout"],
        ))
    return jobs


def run_one(j, mem_max):
    rd = os.path.join(RUNS_DIR, j["name"])
    os.makedirs(rd, exist_ok=True)
    done = os.path.join(rd, "result.txt")
    if os.path.exists(done) and open(done).readline().startswith("OK"):
        txt = open(done).read()
        m = re.search(r"wall_s=([\d.]+)", txt)
        return j["name"], "SKIP(OK)", float(m.group(1)) if m else 0.0

    csc = os.path.join(rd, "sim.csc")
    if j["kind"] == "chain":
        gen = [
            sys.executable, os.path.join(ROOT, "scripts", "gen_csc.py"),
            "--firmware", j["fw"],
            "--hops", str(j["hops"]),
            "--link-prr", str(j["prr"]),
            "--stab", str(rx.STAB[j["mac"]]),
            "--timeout-s", str(rx.SIM_TIMEOUT[j["mac"]]),
            "--title", j["name"],
            "-o", csc,
        ]
    else:
        t = rx.mesh_timing(j["mac"], j["window"], 0, j["cool"])
        gen = [
            sys.executable, os.path.join(ROOT, "scripts", "gen_csc.py"),
            "--firmware", j["fw"],
            "--hops", "0",
            "--link-prr", str(j["prr"]),
            "--stab", str(rx.STAB[j["mac"]]),
            "--timeout-s", str(t["timeout"]),
            "--title", j["name"],
            "-o", csc,
            "--mesh",
            "--mesh-rx", str(j["prr"]),
            "--join-max-s", str(t["join_max"]),
            "--warm-s", str(t["warm"]),
            "--window-s", str(t["window"]),
            "--storm-max-s", str(t["storm_max"]),
            "--cool-s", str(t["cool"]),
            "--end-grace-s", "2",
        ]
    subprocess.run(gen, check=True)

    java = [
        rx.JAVA, "-Xms64M", f"-Xmx{j['heap']}", "-XX:ReservedCodeCacheSize=64M",
        "-XX:CompressedClassSpaceSize=128M", "-XX:MaxMetaspaceSize=192M",
        "--enable-native-access=ALL-UNNAMED",
        "-Dslf4j.provider=ch.qos.logback.classic.spi.LogbackServiceProvider",
        "-cp", rx.COOJA_JAR, "org.contikios.cooja.Main", "--no-gui",
        f"--contiki={rx.CONTIKI}", f"--logdir={rd}",
        f"--random-seed={j['seed']}", csc,
    ]
    if rx.USE_SYSTEMD:
        cmd = ["systemd-run", "--user", "--scope", "--quiet",
               f"-p", f"MemoryMax={mem_max}", "-p", "MemorySwapMax=0",
               "timeout", str(j["wall"])] + java
        pre = None
    else:
        cmd = ["timeout", str(j["wall"])] + java
        pre = rx._limit_as

    t0 = time.time()
    with open(os.path.join(rd, "cooja.log"), "w") as out:
        rc = subprocess.run(cmd, cwd=rd, stdout=out, stderr=subprocess.STDOUT,
                            preexec_fn=pre).returncode
    wall = time.time() - t0
    ok = "TEST OK" in open(os.path.join(rd, "cooja.log"), errors="replace").read()
    res = "OK" if ok else f"FAILED rc={rc}"
    with open(done, "w") as f:
        f.write(f"{res}\nwall_s={wall:.1f}\n")
    return j["name"], res, wall


def do_run(workers, mem_max):
    rx.USE_SYSTEMD = rx._have_systemd_user()
    os.makedirs(RUNS_DIR, exist_ok=True)
    jobs = smoke_jobs()
    for j in jobs:
        if not os.path.exists(j["fw"]):
            sys.exit(f"missing firmware {j['fw']} (run build first)")
    stop = threading.Event()
    wd = threading.Thread(target=rx.mem_watchdog, args=(stop,), daemon=True)
    wd.start()
    open(STATUS_LOG, "w").close()
    t0 = time.time()
    done = 0
    print(f"K0 smoke: {len(jobs)} jobs, workers={workers}, systemd={rx.USE_SYSTEMD}", flush=True)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(run_one, j, mem_max) for j in jobs]
            for f in concurrent.futures.as_completed(futs):
                name, res, w = f.result()
                done += 1
                line = f"{done}/{len(jobs)} {name} {res} wall={w:.1f}s"
                print(line, flush=True)
                with open(STATUS_LOG, "a") as sf:
                    sf.write(line + "\n")
    finally:
        stop.set()
    print(f"K0 smoke finished in {time.time() - t0:.1f}s", flush=True)


def parse_wall(rd):
    p = os.path.join(rd, "result.txt")
    if not os.path.exists(p):
        return "", ""
    lines = open(p).read().splitlines()
    res = lines[0] if lines else ""
    m = re.search(r"wall_s=([\d.]+)", "\n".join(lines))
    return res, float(m.group(1)) if m else ""


def parse_chain_run(j, fw_commit):
    rd = os.path.join(RUNS_DIR, j["name"])
    res, wall_s = parse_wall(rd)
    events, tm = rx.parse_log(os.path.join(rd, "COOJA.testlog"))
    nodes = list(range(1, j["hops"] + 2))
    init = j["hops"] + 1
    hs_i = {int(kv["seq"]): kv for _, n, k, kv in events if k == "PQCW_HS" and n == init}
    hs_r = collections.defaultdict(list)
    for _, n, k, kv in events:
        if k == "PQCW_HS" and n == 1:
            hs_r[kv.get("sid")].append(kv)

    kv_i = hs_i.get(0, {})
    kv_r = hs_r.get(kv_i.get("sid"), [{}])[-1] if kv_i else {}
    succ = int(kv_i.get("status") == "OK" and kv_r.get("status") == "OK")
    lat_ms = float(kv_i["lat_ms"]) if succ else math.nan

    # Net and raw telemetry across all nodes (1..4) over b0 -> e0
    raw, net, _ = rx.net_cost(tm, nodes, 0)
    # Use PQCW_HS crypto_cycles (initiator + responder), matching analyze_results.py
    # (tm b0 is emitted after M1 crypto has already incremented node 4's counter).
    cyc_i = int(kv_i.get("crypto_cycles", 0)) if kv_i else 0
    cyc_r = int(kv_r.get("crypto_cycles", 0)) if kv_r else 0
    cyc_tot = cyc_i + cyc_r

    e_tx_net = net["e_tx_us"] * P_TX_MW / 1e6 if net else math.nan
    e_rx_net = ((net["bytes_rx"] + PHY_OVERHEAD * net["frames_rx"])
                * US_PER_BYTE * P_RX_MW / 1e6) if net else math.nan
    e_listen_net = net["e_listen_us"] * P_RX_MW / 1e6 if net else math.nan
    e_crypto_en = (net["e_crypto_us"] * P_CPU_MW / 1e6) if net else math.nan
    e_crypto_cyc = cyc_tot / F_CPU * P_CPU_MW

    summary = dict(
        fw_commit=fw_commit,
        run=j["name"],
        scenario="chain3_rx100_tsch_b0",
        system=j["system"],
        label=LABELS[j["system"]],
        seed=j["seed"],
        result=res,
        wall_s=wall_s,
        hs_attempted=1,
        hs_ok=succ,
        hsr_pct=100.0 * succ,
        lat_med_ms=round(lat_ms, 1) if succ else "",
        lat_p95_ms=round(lat_ms, 1) if succ else "",
        bytes_tx_net=round(net["bytes_tx"], 1) if net else "",
        frames_tx_net=round(net["frames_tx"], 1) if net else "",
        bytes_rx_net=round(net["bytes_rx"], 1) if net else "",
        frames_rx_net=round(net["frames_rx"], 1) if net else "",
        bytes_tx_raw=raw["bytes_tx"] if raw else "",
        frames_tx_raw=raw["frames_tx"] if raw else "",
        e_radio_tx_mj=round(e_tx_net, 4) if net else "",
        e_radio_rx_mj=round(e_rx_net, 4) if net else "",
        e_radio_net_mj=round(e_tx_net + e_rx_net, 4) if net else "",
        e_listen_net_mj=round(e_listen_net, 4) if net else "",
        e_crypto_mj=round(e_crypto_cyc, 4),
        e_crypto_energest_mj=round(e_crypto_en, 4) if net else "",
        e_total_net_mj=round(e_tx_net + e_rx_net + e_crypto_cyc, 4) if net else "",
        e_total_with_listen_net_mj=round(e_tx_net + e_listen_net + e_crypto_cyc, 4) if net else "",
        crypto_cycles_total=cyc_tot,
        crypto_calibration=CAL_NOTE,
    )
    hs_rows = [dict(
        fw_commit=fw_commit, run=j["name"], scenario="chain3_rx100_tsch_b0",
        system=j["system"], seed=j["seed"], node=init, status_i=kv_i.get("status", "NONE"),
        status_r=kv_r.get("status", "NONE"), success=succ,
        lat_ms=round(lat_ms, 1) if succ else "",
        cycles_i=kv_i.get("crypto_cycles", ""), cycles_r=kv_r.get("crypto_cycles", ""),
    )]
    return summary, hs_rows


def parse_storm_run(j, fw_commit):
    rd = os.path.join(RUNS_DIR, j["name"])
    res, wall_s = parse_wall(rd)
    log = os.path.join(rd, "COOJA.testlog")
    tm = {}
    hs_i = {}
    hs_r = collections.defaultdict(list)
    ph = {}
    kv_re = rx.KV
    for line in open(log, errors="replace"):
        parts = line.rstrip("\n").split(":", 2)
        if len(parts) != 3 or not parts[2].startswith("PQCW_"):
            continue
        t_us, nid, msg = int(parts[0]), int(parts[1]), parts[2]
        kv = dict(kv_re.findall(msg))
        if msg.startswith("PQCW_TM "):
            tag = kv.get("tag")
            rec = {k: int(v) for k, v in kv.items() if k != "tag" and v.lstrip("-").isdigit()}
            rec["t"] = t_us
            tm[(nid, tag)] = rec
            if nid == 1 and tag in ("w", "s", "x", "z"):
                ph[tag] = t_us
        elif msg.startswith("PQCW_HS "):
            if nid == 1:
                hs_r[kv.get("sid")].append(kv)
            else:
                hs_i[nid] = kv

    n_nodes = 20
    fields = ["e_tx_us", "e_listen_us", "e_crypto_us", "bytes_tx", "frames_tx",
              "bytes_rx", "frames_rx", "crypto_cycles"]
    net_sum = {f: 0.0 for f in fields}
    raw_sum = {f: 0 for f in fields}
    for n in range(1, n_nodes + 1):
        if not all((n, t) in tm for t in ("w", "s", "x")):
            continue
        w, s, x = tm[(n, "w")], tm[(n, "s")], tm[(n, "x")]
        dur, span = x["t"] - s["t"], s["t"] - w["t"]
        for f in fields:
            rval = x.get(f, 0) - s.get(f, 0)
            raw_sum[f] += rval
            if f in ("crypto_cycles", "e_crypto_us") or span <= 0:
                net_sum[f] += rval
            else:
                bg = (s.get(f, 0) - w.get(f, 0)) / span * dur
                net_sum[f] += max(0.0, rval - bg)

    e_tx_net = net_sum["e_tx_us"] * P_TX_MW / 1e6
    e_rx_net = ((net_sum["bytes_rx"] + PHY_OVERHEAD * net_sum["frames_rx"])
                * US_PER_BYTE * P_RX_MW / 1e6)
    e_listen_net = net_sum["e_listen_us"] * P_RX_MW / 1e6
    e_crypto_en = net_sum["e_crypto_us"] * P_CPU_MW / 1e6
    e_crypto_cyc = net_sum["crypto_cycles"] / F_CPU * P_CPU_MW

    hs_rows = []
    lats = []
    ok_cnt = 0
    for n in range(2, n_nodes + 1):
        ki = hs_i.get(n, {})
        kr = hs_r.get(ki.get("sid"), [{}])[-1] if ki else {}
        succ = int(ki.get("status") == "OK" and kr.get("status") == "OK")
        ok_cnt += succ
        lat = float(ki["lat_ms"]) if succ else math.nan
        if succ:
            lats.append(lat)
        hs_rows.append(dict(
            fw_commit=fw_commit, run=j["name"], scenario="storm20_tsch_b8",
            system=j["system"], seed=j["seed"], node=n,
            status_i=ki.get("status", "NONE"), status_r=kr.get("status", "NONE"),
            success=succ, lat_ms=round(lat, 1) if succ else "",
            cycles_i=ki.get("crypto_cycles", ""), cycles_r=kr.get("crypto_cycles", ""),
        ))

    lats_sorted = sorted(lats)
    med = statistics.median(lats_sorted) if lats_sorted else math.nan
    if lats_sorted:
        idx = 0.95 * (len(lats_sorted) - 1)
        lo, hi = int(math.floor(idx)), int(math.ceil(idx))
        p95 = lats_sorted[lo] + (idx - lo) * (lats_sorted[hi] - lats_sorted[lo])
    else:
        p95 = math.nan

    summary = dict(
        fw_commit=fw_commit,
        run=j["name"],
        scenario="storm20_tsch_b8",
        system=j["system"],
        label=LABELS[j["system"]],
        seed=j["seed"],
        result=res,
        wall_s=wall_s,
        hs_attempted=19,
        hs_ok=ok_cnt,
        hsr_pct=round(100.0 * ok_cnt / 19.0, 2),
        lat_med_ms=round(med, 1) if not math.isnan(med) else "",
        lat_p95_ms=round(p95, 1) if not math.isnan(p95) else "",
        bytes_tx_net=round(net_sum["bytes_tx"], 1),
        frames_tx_net=round(net_sum["frames_tx"], 1),
        bytes_rx_net=round(net_sum["bytes_rx"], 1),
        frames_rx_net=round(net_sum["frames_rx"], 1),
        bytes_tx_raw=raw_sum["bytes_tx"],
        frames_tx_raw=raw_sum["frames_tx"],
        e_radio_tx_mj=round(e_tx_net, 3),
        e_radio_rx_mj=round(e_rx_net, 3),
        e_radio_net_mj=round(e_tx_net + e_rx_net, 3),
        e_listen_net_mj=round(e_listen_net, 3),
        e_crypto_mj=round(e_crypto_cyc, 3),
        e_crypto_energest_mj=round(e_crypto_en, 3),
        e_total_net_mj=round(e_tx_net + e_rx_net + e_crypto_cyc, 3),
        e_total_with_listen_net_mj=round(e_tx_net + e_listen_net + e_crypto_cyc, 3),
        crypto_cycles_total=int(raw_sum["crypto_cycles"]),
        crypto_calibration=CAL_NOTE,
    )
    return summary, hs_rows


def compute_k1_plan():
    """Define K1 matrix and estimate 2-worker wall-clock time from J3 measured durations."""
    def load_walls(path):
        out = []
        if not os.path.exists(path):
            return out
        for l in open(path):
            m = re.search(r"\d+/\d+\s+(\S+)\s+(\S+)\s+wall=([\d.]+)s", l)
            if m:
                out.append((m.group(1), m.group(2), float(m.group(3))))
        return out

    j3_chain = load_walls(os.path.join(ROOT, "logs", "run_J3__tsch_h.status"))
    j3_storm = load_walls(os.path.join(ROOT, "logs", "run_J3_storm_.status"))
    a1152 = load_walls(os.path.join(ROOT, "logs", "run_A1152.status"))
    run_a = load_walls(os.path.join(ROOT, "logs", "run_A.status"))

    def mean_of(rows, pred):
        vs = [w for name, _, w in rows if pred(name)]
        return (len(vs), statistics.mean(vs), min(vs), max(vs)) if vs else (0, math.nan, math.nan, math.nan)

    # Exact J3 measured means for TSCH B0 chain (h3, h5) and TSCH B8 storm (kem_auth_pqfrag b8)
    j3_h3_p100 = mean_of(j3_chain, lambda n: n.startswith("b0_") and "_tsch_h3_p100_" in n)
    j3_h3_p85 = mean_of(j3_chain, lambda n: n.startswith("b0_") and "_tsch_h3_p85_" in n)
    j3_h5_p100 = mean_of(j3_chain, lambda n: n.startswith("b0_") and "_tsch_h5_p100_" in n)
    j3_h5_p85 = mean_of(j3_chain, lambda n: n.startswith("b0_") and "_tsch_h5_p85_" in n)
    j3_storm_c_b8 = mean_of(j3_storm, lambda n: n.startswith("storm_kem_auth_pqfrag_tsch_b8_"))
    j3_storm_all_b8 = mean_of(j3_storm, lambda n: "_tsch_b8_" in n)

    # Historical CSMA / 1-hop chain durations (not present in J3)
    a_csma_h1 = mean_of(a1152, lambda n: "_csma_h1_" in n)
    a_csma_h3 = mean_of(a1152, lambda n: "_csma_h3_" in n)
    a_csma_h5 = mean_of(run_a, lambda n: "_csma_h5_" in n)
    a_tsch_h1 = mean_of(a1152, lambda n: "_tsch_h1_" in n)

    # K1 matrix:
    #   Chain: 3 hops {1,3,5} x 2 RX {1.00,0.85} x 2 MAC {CSMA, TSCH B0} x 4 systems x 10 seeds = 480 runs
    #   Storm: 20-node TSCH B8 x 4 systems x 10 seeds = 40 runs
    #   Total = 520 runs
    rows = []
    def add_group(group, n_runs, ref_stats, ref_label):
        n_ref, mean_s, min_s, max_s = ref_stats
        tot_1w_s = n_runs * mean_s
        tot_2w_s = tot_1w_s / 2.0
        rows.append(dict(
            k1_group=group,
            runs=n_runs,
            ref_source=ref_label,
            ref_n=n_ref,
            ref_mean_s=round(mean_s, 1),
            ref_min_s=round(min_s, 1),
            ref_max_s=round(max_s, 1),
            est_1worker_min=round(tot_1w_s / 60.0, 1),
            est_2workers_min=round(tot_2w_s / 60.0, 1),
        ))

    add_group("chain_1hop_csma (RX 100/85 x 4 sys x 10 seeds)", 80, a_csma_h1, "logs/run_A1152.status (csma h1; not in J3)")
    add_group("chain_3hop_csma (RX 100/85 x 4 sys x 10 seeds)", 80, a_csma_h3, "logs/run_A1152.status (csma h3; not in J3)")
    add_group("chain_5hop_csma (RX 100/85 x 4 sys x 10 seeds)", 80, a_csma_h5, "logs/run_A.status (csma h5; not in J3)")
    add_group("chain_1hop_tsch_b0 (RX 100/85 x 4 sys x 10 seeds)", 80, a_tsch_h1, "logs/run_A1152.status (tsch h1; not in J3)")
    add_group("chain_3hop_tsch_b0_rx100 (4 sys x 10 seeds)", 40, j3_h3_p100, "logs/run_J3__tsch_h.status (b0 tsch h3 p100)")
    add_group("chain_3hop_tsch_b0_rx85 (4 sys x 10 seeds)", 40, j3_h3_p85, "logs/run_J3__tsch_h.status (b0 tsch h3 p85)")
    add_group("chain_5hop_tsch_b0_rx100 (4 sys x 10 seeds)", 40, j3_h5_p100, "logs/run_J3__tsch_h.status (b0 tsch h5 p100)")
    add_group("chain_5hop_tsch_b0_rx85 (4 sys x 10 seeds)", 40, j3_h5_p85, "logs/run_J3__tsch_h.status (b0 tsch h5 p85)")
    add_group("storm_20node_tsch_b8 (4 sys x 10 seeds) [J3 (c) b8]", 40, j3_storm_c_b8, "logs/run_J3_storm_.status (kem_auth_pqfrag b8)")

    # Total using J3 (c) b8 for storm, plus sensitivity row using J3 all-b8 mean
    tot_runs = sum(r["runs"] for r in rows)
    tot_1w_min = sum(r["est_1worker_min"] for r in rows)
    tot_2w_min = sum(r["est_2workers_min"] for r in rows)
    rows.append(dict(
        k1_group="TOTAL_K1 (chain 480 + storm 40, storm=J3 (c) b8 mean)",
        runs=tot_runs,
        ref_source="J3 (tsch h3/h5 & storm b8) + A/A1152 (csma & tsch h1)",
        ref_n=sum(r["ref_n"] for r in rows),
        ref_mean_s="",
        ref_min_s="",
        ref_max_s="",
        est_1worker_min=round(tot_1w_min, 1),
        est_2workers_min=round(tot_2w_min, 1),
    ))
    # Sensitivity: using J3 all-b8 storm mean (includes (d)+adm b8)
    alt_storm_2w = 40 * j3_storm_all_b8[1] / 120.0
    chain_2w = sum(r["est_2workers_min"] for r in rows[:-2])
    rows.append(dict(
        k1_group="SENSITIVITY_TOTAL_K1 (storm=J3 all b8 mean, incl. (d)+adm)",
        runs=tot_runs,
        ref_source="logs/run_J3_storm_.status (all b8, n=20)",
        ref_n=j3_storm_all_b8[0],
        ref_mean_s=round(j3_storm_all_b8[1], 1),
        ref_min_s=round(j3_storm_all_b8[2], 1),
        ref_max_s=round(j3_storm_all_b8[3], 1),
        est_1worker_min=round((chain_2w + alt_storm_2w) * 2.0, 1),
        est_2workers_min=round(chain_2w + alt_storm_2w, 1),
    ))
    return rows


def do_parse(fw_commit_override=None):
    os.makedirs(OUT_DIR, exist_ok=True)
    if fw_commit_override:
        fw_commit = fw_commit_override
    else:
        fw_commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                                   capture_output=True, text=True).stdout.strip()
    summaries, all_hs = [], []
    for j in smoke_jobs():
        if j["kind"] == "chain":
            s, hs = parse_chain_run(j, fw_commit)
        else:
            s, hs = parse_storm_run(j, fw_commit)
        summaries.append(s)
        all_hs.extend(hs)

    sum_csv = os.path.join(OUT_DIR, "K0_smoke_summary.csv")
    with open(sum_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summaries[0]))
        w.writeheader()
        w.writerows(summaries)

    hs_csv = os.path.join(OUT_DIR, "K0_smoke_handshakes.csv")
    with open(hs_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(all_hs[0]))
        w.writeheader()
        w.writerows(all_hs)

    k1_rows = compute_k1_plan()
    k1_csv = os.path.join(OUT_DIR, "K1_matrix_plan.csv")
    with open(k1_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(k1_rows[0]))
        w.writeheader()
        w.writerows(k1_rows)

    print("=== K0 SMOKE SUMMARY ===")
    for s in summaries:
        print(f"{s['run']:38s} {s['result']:4s} wall={str(s['wall_s']):>6s}s "
              f"HSR={s['hsr_pct']:5.1f}% ({s['hs_ok']}/{s['hs_attempted']}) "
              f"lat_med={str(s['lat_med_ms']):>8s}ms lat_p95={str(s['lat_p95_ms']):>8s}ms "
              f"txB={str(s['bytes_tx_net']):>7s} txF={str(s['frames_tx_net']):>5s} "
              f"E_rad={str(s['e_radio_net_mj']):>7s}mJ E_cry={str(s['e_crypto_mj']):>6s}mJ")
    print("\n=== K1 MATRIX PLAN ===")
    for r in k1_rows:
        print(f"{r['k1_group']:60s} runs={r['runs']:3d} ref_mean={str(r['ref_mean_s']):>6s}s "
              f"2w={r['est_2workers_min']:6.1f}min")


def main():
    global RUNS_DIR, STATUS_LOG
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("action", choices=["build", "run", "parse"])
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--mem-max", default="1200M")
    ap.add_argument("--tag", default="", help="optional suffix for run directory (e.g. _v2)")
    ap.add_argument("--fw-commit", default="", help="override fw_commit recorded in CSVs")
    a = ap.parse_args()
    if a.tag:
        RUNS_DIR = os.path.join(ROOT, "logs", "runs", "K0" + a.tag)
        STATUS_LOG = os.path.join(ROOT, "logs", f"run_K0{a.tag}.status")
    if a.action == "build":
        do_build()
    elif a.action == "run":
        do_run(a.workers, a.mem_max)
    else:
        do_parse(a.fw_commit or None)


if __name__ == "__main__":
    main()
