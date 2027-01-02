#!/usr/bin/env python3
"""Phase 4.8b K1 full 10-seed matrix builder & resumable incremental runner.

Matrix (520 runs total, firmware built from clean HEAD, 0 warnings):
  1. Chain (480 runs, executed first):
       hops {1, 3, 5} x RX {1.00, 0.85} x MAC {csma, tsch B0}
       x systems {classical, hybrid, baseline_sig (a), kem_auth_pqfrag (c)}
       x seeds 1..10
  2. Storm (40 runs, executed after chain):
       20-node mesh storm, RX 0.90 (MESH_RX), TSCH B8 (600 s cool-down)
       x systems {classical, hybrid, baseline_sig (a), kem_auth_pqfrag (c)}
       x seeds 1..10

Incremental persistence & resume:
  - As each run completes, its parsed result is appended immediately (under a
    lock + flush) to:
      experiments/results/phase4_8/K1_chain_runs.csv
      experiments/results/phase4_8/K1_storm_runs.csv
      experiments/results/phase4_8/K1_storm_handshakes.csv
  - On restart, runs already recorded as OK in the CSV are skipped; runs whose
    logs/runs/K1/<run>/result.txt is OK but not yet in the CSV are parsed from
    disk without re-running Cooja.
  - Every row includes fw_commit (from build/fw/K1_fw_commit.txt).

Usage:
  python3 scripts/run_k1.py build
  python3 scripts/run_k1.py run [--workers 2] [--phase all|chain|storm]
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

ROOT = rx.ROOT
FW_DIR = rx.FW_DIR
RUNS_DIR = os.path.join(ROOT, "logs", "runs", "K1")
OUT_DIR = os.path.join(ROOT, "experiments", "results", "phase4_8")
BUILD_LOG = os.path.join(ROOT, "logs", "fw_build_K1.log")
STATUS_LOG = os.path.join(ROOT, "logs", "run_K1.status")
COMMIT_FILE = os.path.join(FW_DIR, "K1_fw_commit.txt")

CHAIN_CSV = os.path.join(OUT_DIR, "K1_chain_runs.csv")
STORM_CSV = os.path.join(OUT_DIR, "K1_storm_runs.csv")
STORM_HS_CSV = os.path.join(OUT_DIR, "K1_storm_handshakes.csv")

# Energy constants (identical to scripts/analyze_results.py, nRF52840 3 V)
P_TX_MW, P_RX_MW, P_CPU_MW = 14.4, 13.8, 10.0
F_CPU = 64e6
US_PER_BYTE = 32.0
PHY_OVERHEAD = 8

SYSTEMS = ["classical", "hybrid", "baseline_sig", "kem_auth_pqfrag"]
DGRAM = {"classical": 0, "hybrid": 0, "baseline_sig": 1152, "kem_auth_pqfrag": 0}
HOPS = [1, 3, 5]
PRRS = [1.0, 0.85]
MACS = ["csma", "tsch"]
SEEDS = list(range(1, 11))

CAL_NOTE = ("lower_bound_quoted_m4_asm: pqm4 m4fstack/m4f (3d30868) + "
            "Fujii-Aranha LATINCRYPT2017 Table2; firmware compiles portable C")

CHAIN_FIELDS = [
    "fw_commit", "run", "mac", "burst", "hops", "prr", "system", "seed",
    "result", "wall_s", "ready_s", "status_i", "status_r", "success",
    "lat_ms", "dur_ms", "restarts", "rounds", "nack_tx", "nack_rx",
    "bytes_tx_net", "frames_tx_net", "bytes_rx_net", "frames_rx_net",
    "bytes_tx_raw", "frames_tx_raw", "bytes_rx_raw", "frames_rx_raw",
    "e_radio_tx_mj", "e_radio_rx_mj", "e_radio_net_mj", "e_listen_net_mj",
    "e_crypto_mj", "e_crypto_energest_mj",
    "e_total_net_mj", "e_total_with_listen_net_mj",
    "duty_pct", "cycles_i", "cycles_r", "crypto_cycles_total",
    "crypto_calibration",
]

STORM_FIELDS = [
    "fw_commit", "run", "mac", "burst", "prr", "system", "seed",
    "result", "wall_s", "sensors", "joined", "hs_ok", "hsr_pct",
    "storm_s", "lat_med_ms", "lat_p95_ms",
    "pdr_warm", "pdr_storm", "pdr_cool",
    "bg_sent_warm", "bg_sent_storm", "bg_sent_cool",
    "psw_storm", "psw_rate", "tsch_leave_storm", "tsch_leave_cool",
    "bytes_tx_net", "frames_tx_net", "bytes_rx_net", "frames_rx_net",
    "bytes_tx_raw", "frames_tx_raw",
    "e_radio_tx_mj", "e_radio_rx_mj", "e_radio_net_mj", "e_listen_net_mj",
    "e_crypto_mj", "e_crypto_energest_mj",
    "e_total_net_mj", "e_total_with_listen_net_mj",
    "e_per_node_net_mj", "e_per_node_with_listen_net_mj",
    "crypto_cycles_total", "crypto_calibration",
]

STORM_HS_FIELDS = [
    "fw_commit", "run", "system", "seed", "node",
    "status_i", "status_r", "success", "lat_ms", "t_session_ms",
    "restarts", "nack_total", "cycles_i", "cycles_r",
]


def fw_path(system, mac, storm):
    if storm:
        return os.path.join(FW_DIR, f"k1_{system}_tsch_mesh_b8.cooja")
    tag = "b0" if mac == "tsch" else "csma"
    return os.path.join(FW_DIR, f"k1_{system}_{tag}.cooja")


def get_fw_commit():
    if os.path.exists(COMMIT_FILE):
        return open(COMMIT_FILE).read().strip()
    return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                          capture_output=True, text=True).stdout.strip()


def do_build():
    dirty = subprocess.run(["git", "status", "--porcelain", "--", "src"], cwd=ROOT,
                           capture_output=True, text=True).stdout.strip()
    if dirty:
        sys.exit(f"K1 firmware must be built from a clean src/ tree:\n{dirty}")
    os.makedirs(FW_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(BUILD_LOG), exist_ok=True)
    node = os.path.join(ROOT, "src", "node")
    head = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                          capture_output=True, text=True).stdout.strip()

    variants = []
    for s in SYSTEMS:
        variants.append((s, "csma", 0))
    for s in SYSTEMS:
        variants.append((s, "tsch", 0))
    for s in SYSTEMS:
        variants.append((s, "tsch", 1))

    warn_total = 0
    with open(BUILD_LOG, "w") as log:
        for s, mac, storm in variants:
            subprocess.run(["make", "TARGET=cooja", "clean"], cwd=node, stdout=log, stderr=log)
            cmd = [
                "make", "-j8", "TARGET=cooja", "pqc-node.cooja",
                f"PQCW_CFG={s}", f"PQCW_MAC={mac}", "PQCW_QBUF=fair",
                "PQCW_DIAG=0", "PQCW_FIX47=1",
            ]
            if mac == "tsch":
                cmd.append(f"PQCW_BURST={8 if storm else 0}")
            if DGRAM[s]:
                cmd.append(f"PQCW_RAW_DGRAM={DGRAM[s]}")
            if storm:
                cmd.append("PQCW_MESH=1")
            log.write(f"\n=== K1 BUILD {s} mac={mac} storm={storm}: {' '.join(cmd)} ===\n")
            log.flush()
            r = subprocess.run(cmd, cwd=node, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
            log.write(r.stdout)
            log.flush()
            if r.returncode != 0:
                sys.exit(f"K1 build failed: {s} mac={mac} storm={storm} (see {BUILD_LOG})")
            nw = len(re.findall(r":\s*warning:", r.stdout))
            warn_total += nw
            dst = fw_path(s, mac, storm)
            os.replace(os.path.join(node, "build", "cooja", "pqc-node.cooja"), dst)
            print(f"built {os.path.relpath(dst, ROOT)} (warnings={nw})", flush=True)

    with open(COMMIT_FILE, "w") as f:
        f.write(head + "\n")
    print(f"K1 BUILD DONE: {len(variants)}/{len(variants)} firmwares, "
          f"fw_commit={head}, total_warnings={warn_total}", flush=True)
    if warn_total != 0:
        sys.exit(f"ERROR: expected 0 warnings, got {warn_total}")


def build_jobs(phase):
    chain_jobs, storm_jobs = [], []
    if phase in ("all", "chain"):
        for mac in MACS:
            for hops in HOPS:
                for prr in PRRS:
                    for seed in SEEDS:
                        for s in SYSTEMS:
                            b = 0 if mac == "tsch" else -1
                            ptag = int(round(prr * 100))
                            mtag = "tsch_b0" if mac == "tsch" else "csma"
                            chain_jobs.append(dict(
                                name=f"chain_h{hops}_p{ptag}_{mtag}_{s}_s{seed}",
                                kind="chain",
                                system=s,
                                mac=mac,
                                burst=b,
                                hops=hops,
                                prr=prr,
                                seed=seed,
                                fw=fw_path(s, mac, 0),
                                heap="512M",
                                wall=rx.WALL_TIMEOUT_S,
                            ))
    if phase in ("all", "storm"):
        win = rx.MESH_WINDOWS["tsch"]["storm"]
        mt = rx.mesh_timing("tsch", win, 0, rx.HDIAG_COOL_S)
        for seed in SEEDS:
            for s in SYSTEMS:
                storm_jobs.append(dict(
                    name=f"storm20_tsch_b8_{s}_s{seed}",
                    kind="storm",
                    system=s,
                    mac="tsch",
                    burst=8,
                    hops=0,
                    prr=rx.MESH_RX,
                    seed=seed,
                    fw=fw_path(s, "tsch", 1),
                    heap="768M",
                    wall=rx.MESH_WALL_S["tsch"],
                    window=win,
                    cool=rx.HDIAG_COOL_S,
                    timeout=mt["timeout"],
                ))
    return chain_jobs, storm_jobs


def load_done_runs(csv_path):
    done = set()
    if not os.path.exists(csv_path):
        return done
    with open(csv_path, newline="") as f:
        for r in csv.DictReader(f):
            if r.get("result") == "OK":
                done.add(r["run"])
    return done


def append_rows(csv_path, fieldnames, rows):
    os.makedirs(os.path.dirname(csv_path), exist_ok=True)
    need_hdr = (not os.path.exists(csv_path)) or (os.path.getsize(csv_path) == 0)
    with open(csv_path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        if need_hdr:
            w.writeheader()
        w.writerows(rows)
        f.flush()
        os.fsync(f.fileno())


def run_cooja_if_needed(j, mem_max):
    rd = os.path.join(RUNS_DIR, j["name"])
    os.makedirs(rd, exist_ok=True)
    res_file = os.path.join(rd, "result.txt")
    if os.path.exists(res_file):
        lines = open(res_file).read().splitlines()
        if lines and lines[0].startswith("OK"):
            m = re.search(r"wall_s=([\d.]+)", "\n".join(lines))
            return "OK", float(m.group(1)) if m else 0.0, True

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
               "-p", f"MemoryMax={mem_max}", "-p", "MemorySwapMax=0",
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
    with open(res_file, "w") as f:
        f.write(f"{res}\nwall_s={wall:.1f}\n")
    return res, wall, False


def parse_chain_run(j, fw_commit, res, wall_s):
    rd = os.path.join(RUNS_DIR, j["name"])
    events, tm = rx.parse_log(os.path.join(rd, "COOJA.testlog"))
    nodes = list(range(1, j["hops"] + 2))
    init = j["hops"] + 1
    ready = [t for t, n, k, _ in events if k == "PQCW_READY" and n == init]
    hs_i = {int(kv["seq"]): kv for _, n, k, kv in events if k == "PQCW_HS" and n == init}
    hs_r = collections.defaultdict(list)
    for _, n, k, kv in events:
        if k == "PQCW_HS" and n == 1:
            hs_r[kv.get("sid")].append(kv)

    kv_i = hs_i.get(0, {})
    kv_r = hs_r.get(kv_i.get("sid"), [{}])[-1] if kv_i else {}
    succ = int(kv_i.get("status") == "OK" and kv_r.get("status") == "OK")
    lat_ms = float(kv_i["lat_ms"]) if succ else math.nan

    raw, net, dur_us = rx.net_cost(tm, nodes, 0)
    cyc_i = int(kv_i.get("crypto_cycles", 0)) if kv_i else 0
    cyc_r = int(kv_r.get("crypto_cycles", 0)) if kv_r else 0
    cyc_tot = cyc_i + cyc_r

    e_tx_net = net["e_tx_us"] * P_TX_MW / 1e6 if net else math.nan
    e_rx_net = ((net["bytes_rx"] + PHY_OVERHEAD * net["frames_rx"])
                * US_PER_BYTE * P_RX_MW / 1e6) if net else math.nan
    e_listen_net = net["e_listen_us"] * P_RX_MW / 1e6 if net else math.nan
    e_crypto_en = net["e_crypto_us"] * P_CPU_MW / 1e6 if net else math.nan
    e_crypto_cyc = cyc_tot / F_CPU * P_CPU_MW
    duty_pct = (100.0 * (raw["e_tx_us"] + raw["e_listen_us"])
                / ((j["hops"] + 1) * dur_us)) if (raw and dur_us and dur_us > 0) else math.nan

    return dict(
        fw_commit=fw_commit,
        run=j["name"],
        mac=j["mac"],
        burst=j["burst"],
        hops=j["hops"],
        prr=j["prr"],
        system=j["system"],
        seed=j["seed"],
        result=res,
        wall_s=round(wall_s, 1),
        ready_s=round(ready[0] / 1e6, 1) if ready else "",
        status_i=kv_i.get("status", "NONE"),
        status_r=kv_r.get("status", "NONE"),
        success=succ,
        lat_ms=round(lat_ms, 1) if succ else "",
        dur_ms=round(dur_us / 1000.0, 1) if dur_us else "",
        restarts=kv_i.get("restarts", ""),
        rounds=kv_i.get("rounds", ""),
        nack_tx=kv_i.get("nack_tx", ""),
        nack_rx=kv_i.get("nack_rx", ""),
        bytes_tx_net=round(net["bytes_tx"], 1) if net else "",
        frames_tx_net=round(net["frames_tx"], 1) if net else "",
        bytes_rx_net=round(net["bytes_rx"], 1) if net else "",
        frames_rx_net=round(net["frames_rx"], 1) if net else "",
        bytes_tx_raw=raw["bytes_tx"] if raw else "",
        frames_tx_raw=raw["frames_tx"] if raw else "",
        bytes_rx_raw=raw["bytes_rx"] if raw else "",
        frames_rx_raw=raw["frames_rx"] if raw else "",
        e_radio_tx_mj=round(e_tx_net, 4) if net else "",
        e_radio_rx_mj=round(e_rx_net, 4) if net else "",
        e_radio_net_mj=round(e_tx_net + e_rx_net, 4) if net else "",
        e_listen_net_mj=round(e_listen_net, 4) if net else "",
        e_crypto_mj=round(e_crypto_cyc, 4),
        e_crypto_energest_mj=round(e_crypto_en, 4) if net else "",
        e_total_net_mj=round(e_tx_net + e_rx_net + e_crypto_cyc, 4) if net else "",
        e_total_with_listen_net_mj=round(e_tx_net + e_listen_net + e_crypto_cyc, 4) if net else "",
        duty_pct=round(duty_pct, 4) if not math.isnan(duty_pct) else "",
        cycles_i=cyc_i,
        cycles_r=cyc_r,
        crypto_cycles_total=cyc_tot,
        crypto_calibration=CAL_NOTE,
    )


def parse_storm_run(j, fw_commit, res, wall_s):
    rd = os.path.join(RUNS_DIR, j["name"])
    log = os.path.join(rd, "COOJA.testlog")
    tm, netc, hs_i, ph, ready = {}, {}, {}, {}, {}
    hs_r = collections.defaultdict(list)
    tx_bg, rx_bg = {}, set()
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
        elif msg.startswith("PQCW_NET "):
            tag = kv.get("tag")
            netc[(nid, tag)] = {k: int(kv.get(k, 0)) for k in ("psw", "tsch_leave")}
        elif msg.startswith("PQCW_READY "):
            ready[nid] = int(kv.get("rank", 0))
        elif msg.startswith("PQCW_DTX "):
            tx_bg[(nid, int(kv["seq"]))] = t_us
        elif msg.startswith("PQCW_DRX "):
            rx_bg.add((int(kv["src"]), int(kv["seq"])))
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
    e_tot = e_tx_net + e_rx_net + e_crypto_cyc
    e_tot_l = e_tx_net + e_listen_net + e_crypto_cyc

    def pdr(a, b):
        ks = [k for k, t in tx_bg.items() if a <= t < b]
        return len(ks), sum(1 for k in ks if k in rx_bg)

    if all(k in ph for k in ("w", "s", "x", "z")):
        n_w, r_w = pdr(ph["w"], ph["s"])
        n_s, r_s = pdr(ph["s"], ph["x"])
        n_c, r_c = pdr(ph["x"], ph["z"] - 15_000_000)
        storm_s = (ph["x"] - ph["s"]) / 1e6 - 10.0
    else:
        n_w = r_w = n_s = r_s = n_c = r_c = 0
        storm_s = math.nan

    psw_storm = sum(netc[(n, "x")]["psw"] - netc[(n, "s")]["psw"]
                    for n in range(1, n_nodes + 1)
                    if (n, "s") in netc and (n, "x") in netc)
    tl_storm = sum(netc[(n, "x")]["tsch_leave"] - netc[(n, "s")]["tsch_leave"]
                   for n in range(1, n_nodes + 1)
                   if (n, "s") in netc and (n, "x") in netc)
    tl_cool = sum(netc[(n, "z")]["tsch_leave"] - netc[(n, "x")]["tsch_leave"]
                  for n in range(1, n_nodes + 1)
                  if (n, "x") in netc and (n, "z") in netc)
    psw_rate = (psw_storm / ((n_nodes - 1) * (storm_s / 60.0))
                if (not math.isnan(storm_s) and storm_s > 0) else math.nan)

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
        nack_tot = (int(ki.get("nack_tx", 0)) + int(kr.get("nack_tx", 0))) if succ else ""
        hs_rows.append(dict(
            fw_commit=fw_commit,
            run=j["name"],
            system=j["system"],
            seed=j["seed"],
            node=n,
            status_i=ki.get("status", "NONE"),
            status_r=kr.get("status", "NONE"),
            success=succ,
            lat_ms=round(lat, 1) if succ else "",
            t_session_ms=round(lat, 1) if succ else 900000.0,
            restarts=ki.get("restarts", ""),
            nack_total=nack_tot,
            cycles_i=ki.get("crypto_cycles", ""),
            cycles_r=kr.get("crypto_cycles", ""),
        ))

    lats_sorted = sorted(lats)
    med = statistics.median(lats_sorted) if lats_sorted else math.nan
    if lats_sorted:
        idx = 0.95 * (len(lats_sorted) - 1)
        lo, hi = int(math.floor(idx)), int(math.ceil(idx))
        p95 = lats_sorted[lo] + (idx - lo) * (lats_sorted[hi] - lats_sorted[lo])
    else:
        p95 = math.nan

    run_row = dict(
        fw_commit=fw_commit,
        run=j["name"],
        mac=j["mac"],
        burst=j["burst"],
        prr=j["prr"],
        system=j["system"],
        seed=j["seed"],
        result=res,
        wall_s=round(wall_s, 1),
        sensors=19,
        joined=len(ready),
        hs_ok=ok_cnt,
        hsr_pct=round(100.0 * ok_cnt / 19.0, 2),
        storm_s=round(storm_s, 1) if not math.isnan(storm_s) else "",
        lat_med_ms=round(med, 1) if not math.isnan(med) else "",
        lat_p95_ms=round(p95, 1) if not math.isnan(p95) else "",
        pdr_warm=round(100.0 * r_w / max(n_w, 1), 2),
        pdr_storm=round(100.0 * r_s / max(n_s, 1), 2),
        pdr_cool=round(100.0 * r_c / max(n_c, 1), 2),
        bg_sent_warm=n_w,
        bg_sent_storm=n_s,
        bg_sent_cool=n_c,
        psw_storm=psw_storm,
        psw_rate=round(psw_rate, 4) if not math.isnan(psw_rate) else "",
        tsch_leave_storm=tl_storm,
        tsch_leave_cool=tl_cool,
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
        e_total_net_mj=round(e_tot, 3),
        e_total_with_listen_net_mj=round(e_tot_l, 3),
        e_per_node_net_mj=round(e_tot / n_nodes, 3),
        e_per_node_with_listen_net_mj=round(e_tot_l / n_nodes, 3),
        crypto_cycles_total=int(raw_sum["crypto_cycles"]),
        crypto_calibration=CAL_NOTE,
    )
    return run_row, hs_rows


def execute_phase(phase_name, jobs, workers, mem_max, fw_commit, lock, total_all, done_counter):
    csv_path = CHAIN_CSV if phase_name == "chain" else STORM_CSV
    already = load_done_runs(csv_path)
    pending = [j for j in jobs if j["name"] not in already]
    done_counter[0] += len(jobs) - len(pending)
    print(f"=== K1 {phase_name}: total={len(jobs)}, already_in_csv={len(jobs) - len(pending)}, "
          f"to_run={len(pending)} ===", flush=True)
    if not pending:
        return

    for j in pending:
        if not os.path.exists(j["fw"]):
            sys.exit(f"missing firmware: {j['fw']} (run build first)")

    def worker(j):
        res, wall_s, reused = run_cooja_if_needed(j, mem_max)
        if j["kind"] == "chain":
            row = parse_chain_run(j, fw_commit, res, wall_s)
            with lock:
                if res == "OK":
                    append_rows(CHAIN_CSV, CHAIN_FIELDS, [row])
                done_counter[0] += 1
                tag = "REUSE" if reused else res
                line = (f"{done_counter[0]}/{total_all} {j['name']} {tag} "
                        f"wall={wall_s:.1f}s ok={row['success']} lat={row['lat_ms']}")
                print(line, flush=True)
                with open(STATUS_LOG, "a") as sf:
                    sf.write(line + "\n")
        else:
            row, hs_rows = parse_storm_run(j, fw_commit, res, wall_s)
            with lock:
                if res == "OK":
                    append_rows(STORM_CSV, STORM_FIELDS, [row])
                    append_rows(STORM_HS_CSV, STORM_HS_FIELDS, hs_rows)
                done_counter[0] += 1
                tag = "REUSE" if reused else res
                line = (f"{done_counter[0]}/{total_all} {j['name']} {tag} "
                        f"wall={wall_s:.1f}s hsr={row['hsr_pct']}% ({row['hs_ok']}/19) "
                        f"lat_med={row['lat_med_ms']}")
                print(line, flush=True)
                with open(STATUS_LOG, "a") as sf:
                    sf.write(line + "\n")
        return j["name"], res

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(worker, j) for j in pending]
        for f in concurrent.futures.as_completed(futs):
            f.result()


def do_run(workers, mem_max, phase):
    rx.USE_SYSTEMD = rx._have_systemd_user()
    os.makedirs(RUNS_DIR, exist_ok=True)
    os.makedirs(OUT_DIR, exist_ok=True)
    fw_commit = get_fw_commit()
    chain_jobs, storm_jobs = build_jobs(phase)
    total_all = len(chain_jobs) + len(storm_jobs)
    done_counter = [0]
    lock = threading.Lock()

    stop = threading.Event()
    threading.Thread(target=rx.mem_watchdog, args=(stop,), daemon=True).start()
    t0 = time.time()
    print(f"K1 run start: fw_commit={fw_commit}, phase={phase}, total={total_all}, "
          f"workers={workers}, systemd={rx.USE_SYSTEMD}", flush=True)
    try:
        if chain_jobs:
            execute_phase("chain", chain_jobs, workers, mem_max, fw_commit, lock, total_all, done_counter)
        if storm_jobs:
            execute_phase("storm", storm_jobs, workers, mem_max, fw_commit, lock, total_all, done_counter)
    finally:
        stop.set()
    print(f"K1 run finished in {(time.time() - t0) / 60.0:.1f} min", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("action", choices=["build", "run"])
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--mem-max", default="1200M")
    ap.add_argument("--phase", choices=["all", "chain", "storm"], default="all")
    a = ap.parse_args()
    if a.action == "build":
        do_build()
    else:
        do_run(a.workers, a.mem_max, a.phase)


if __name__ == "__main__":
    main()
