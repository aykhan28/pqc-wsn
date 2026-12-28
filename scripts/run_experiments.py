#!/usr/bin/env python3
"""Phase 4 experiment runner: builds the firmware, generates the Cooja
simulations of Experiments A, B and C, runs them in parallel inside
memory-limited systemd scopes and writes one CSV row per handshake.

  scripts/run_experiments.py build                 # firmware -> build/fw/
  scripts/run_experiments.py run A --seeds 1-20    # or B, C, pilot
  scripts/run_experiments.py parse A               # logs -> experiments/results/

Raw simulation output goes to logs/runs/<exp>/<run>/ (never committed);
parsed results go to experiments/results/<exp>_handshakes.csv and
<exp>_runs.csv.

Network-wide cost of a handshake: for every node, the difference of the
PQCW_TM snapshots taken when the handshake starts (b<seq>) and ends
(e<seq>), summed over all nodes. Background traffic (RPL, TSCH beacons) is
estimated per node from the snapshots r (initiator ready) and b0 (first
start) and subtracted in proportion to the handshake duration ("*_net"
columns); the uncorrected sums are kept as "*_raw".
"""
import argparse
import concurrent.futures as cf
import csv
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import threading
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONTIKI = os.path.join(ROOT, "third_party", "contiki-ng")
COOJA_JAR = os.path.join(CONTIKI, "tools", "cooja", "build", "install", "cooja", "lib",
                         "cooja-full.jar")
JAVA = os.path.join(ROOT, "third_party", ".gradle", "jdks", "eclipse_adoptium-25-amd64-linux.2",
                    "bin", "java")
FW_DIR = os.environ.get("PQCW_FW_DIR", os.path.join(ROOT, "build", "fw"))
RUNS_DIR = os.path.join(ROOT, "logs", "runs")
RES_DIR = os.path.join(ROOT, "experiments", "results")
PY = os.path.join(ROOT, ".venv", "bin", "python")

SYSTEMS = ["baseline_sig", "kem_auth_raw", "kem_auth_pqfrag", "full_adaptive"]
MACS = ["csma", "tsch"]
HOPS = [1, 3, 5]
PRRS = [1.0, 0.85]
STAB = {"csma": 15, "tsch": 30}
# Simulated-time limit per run (s): network formation + handshake deadline.
SIM_TIMEOUT = {"csma": 900, "tsch": 2400}
WALL_TIMEOUT_S = 1800

# Experiment C: adaptive transition scenario (time-compressed battery trace).
# The gap respects the responder's KA_INIT rate limit (2 per peer per 60 s).
ADAPT_REKEYS, ADAPT_GAP_S = 15, 45
ADAPT_SIM_TIMEOUT = 3000
ADAPT_BATT_E0_J, ADAPT_BATT_STEP_J = 3000, 150
ADAPT_PRR_SCHEDULE = "0:1.0,5:0.95,10:0.9"

# Phase 4.5. Experiment D: 5-hop root cause (buffer sizes, RAW datagram size).
D_QBUFS = ["32", "64"]
# 1152 B: IPv6 (40) + UDP (8) + RPL-Lite SRH (8 + (hops - 1) * (16 - CmprI),
# padded to 8) stays <= 1280 B up to 10 hops for any addresses sharing a /64
# prefix (CmprI >= 8); the Phase 4 value of 1200 B only fits up to 4 hops.
D_DGRAMS = [1152]
D_QBUF_SEEDS = 5
# 448 B: 6 fragments, so sicslowpan's check (fragments + 1 free queue buffers)
# and the sender's pacing check (frames + 2) pass with stock QUEUEBUF = 8.
D2_DGRAM = 448
# Experiment F: 20-node mesh. (a) uses the MTU-safe RAW datagram (deep nodes).
F_SYSTEMS = ["baseline_sig", "kem_auth_pqfrag", "full_adaptive"]
MESH_DGRAM = {"baseline_sig": 1152, "kem_auth_pqfrag": 0, "full_adaptive": 0}
# Mesh timeline per MAC (s): join limit, warm-up, storm window, storm limit,
# cool-down, simulated-time limit. UDGM SUCCESS_RATIO_RX = 0.90.
# The storm limit is the start window plus the handshake deadline and margin.
MESH_T = {"csma": dict(join_max=600, warm=180, cool=180, deadline=300, margin=300),
          "tsch": dict(join_max=1500, warm=300, cool=300, deadline=900, margin=300)}
# Re-keying scenarios: every sensor starts its handshake at a uniform random
# offset within the window ("storm": near-simultaneous; "stagger": spread).
MESH_WINDOWS = {"csma": {"storm": 30, "stagger": 300}, "tsch": {"storm": 120}}


def mesh_timing(mac, window, extra=0, cool=None):
    t = dict(MESH_T[mac], window=window)
    if cool:
        t["cool"] = cool
    t["storm_max"] = window + t["deadline"] + t["margin"] + extra
    t["timeout"] = t["join_max"] + t["warm"] + t["storm_max"] + t["cool"] + 120
    return t
MESH_RX = 0.90
MESH_WALL_S = {"csma": 3600, "tsch": 4 * 3600}  # 20 motes: wall-clock limit per run
F_TSCH_SEEDS = 10
# Experiment E: per-link PRR sweep at 3 hops.
E_PRRS = [1.0, 0.95, 0.90, 0.85, 0.75, 0.70]

# Phase 4.6. Experiment G: active PQ-Frag DoS (forged NACK flood + poisoned
# look-ahead blocks from the on-path forwarder next to the initiator) against
# unguarded and guarded PQ-Frag, 3 hops, lossless links, 3 handshakes per run
# (the gap respects the responder's 2-per-peer-per-60-s INIT rate limit).
G_SEEDS = 20
G_REKEYS, G_GAP_S = 3, 45
G_SIM_TIMEOUT = {"csma": 1800, "tsch": 3600}
G_SCENARIOS = (("plain", 0, 0), ("plain_atk", 0, 12), ("guard", 1, 0), ("guard_atk", 1, 12))
# Experiment H: the Experiment F storm with network-health counters, (d) also
# with congestion-aware admission control ("adm 1").
H_RUNS = (("baseline_sig", 0), ("kem_auth_pqfrag", 0), ("full_adaptive", 0),
          ("full_adaptive", 1))
# Admission control may defer a handshake by up to max_defer_s (src/adaptive/admission.c:
# 300 s CSMA, 900 s TSCH) before its deadline starts. The storm phase must cover
# window + max_defer + deadline. On CSMA the default storm_max (window + deadline +
# 300 s margin = 630 s) already equals that bound; on TSCH (1320 s < 1920 s) the
# admission runs get the missing 900 s. Runs without admission resolve every handshake
# within ~1020 s, so their storm phase never reaches either limit.
H_ADM_EXTRA_S = {"csma": 0, "tsch": 900}
# Phase 4.7a, Step 1.1: TSCH storm diagnosis, seed 1, diagnosis firmware with full mote
# logs and a 600 s recovery (cool-down) window instead of 300 s.
HDIAG_RUNS = (("kem_auth_pqfrag", 0), ("full_adaptive", 1))
HDIAG_COOL_S = 600
# Phase 4.7a, Step 1.3: guarded handshakes that failed under attack in Experiment G,
# replayed with the diagnosis firmware (PQ-Frag event trace); (MAC, seed).
GDIAG_RUNS = (("csma", 1), ("csma", 11), ("tsch", 1), ("tsch", 10))
H_SEEDS = 10
# Firmware sets built from the Phase 4.6 sources keep their own names, so the
# Phase 4 / 4.5 firmware stays reproducible.
FW_SUFFIX = {"F": "_mesh", "Fdiag": "_mesh", "G": "_p46", "H": "_mesh46", "Hdiag": "_mesh46",
             "Gdiag": "_p46", "Hdiag47": "_mesh47", "H47": "_mesh47", "H47o": "_mesh47o",
             "E47": "_p47"}
# Phase 4.7a ablation: H47o = Orchestra fix only (PQCW_FIX_FAILED=0).
# E47: Experiment E TSCH points at RX <= 0.75 on the fixed firmware.
E47_PRRS = [0.75, 0.70]
# Phase 4.7a burst sub-matrix (TSCH only, fixed firmware, PQCW_BST probe):
# I1 chain, I2 20-node storm with a 600 s recovery window.
BURSTS = [0, 4, 8]
I1_SYSTEMS = ["baseline_sig", "kem_auth_pqfrag", "full_adaptive"]
I1_DIAG_SYSTEMS = ["baseline_sig", "kem_auth_pqfrag"]
I1_DGRAM = {"baseline_sig": 1152, "kem_auth_pqfrag": 0, "full_adaptive": 0}
I2_RUNS = (("kem_auth_pqfrag", 0), ("full_adaptive", 1))
# I2 burst-mode diagnosis: (c), BURST 0 / 8, seeds 1-3, queue / transmission probe.
I2_DIAG_BURSTS = [0, 8]
I2_DIAG_SEEDS = 3
I_SEEDS = 10
# Phase 4.7b Stage 1 smoke test (J0, seed 1, no comparison): ephemeral cells
# (eph) next to BURST 0 / BURST 8, all with the queue probe, the diagnosis
# logs and the unicast-attempt log (PQCW_UALOG).
J0_MODES = ["b0", "b8", "eph"]
J0_SYSTEMS = ["kem_auth_pqfrag", "full_adaptive"]
J0_HOPS = [3, 5]
J0_PRRS = [1.0, 0.85]
J0_TAIL_S = 60  # chain: idle tail before the final tag z (leak check)


# --------------------------------------------------------------------------
# Firmware
# --------------------------------------------------------------------------
MESH_SUFFIX = "_mesh"
# (scenario, system) pairs re-run by experiment Fdiag.
F_DIAG_RUNS = (("stagger", "full_adaptive"), ("storm", "kem_auth_pqfrag"))
F_DIAG_TSCH_RUNS = (("storm", "kem_auth_pqfrag"),)


def fw_name(system, mac, qbuf="fair", diag=0, dgram=0):
    n = f"{system}_{mac}"
    if qbuf == "stock":
        n += "_stock"
    elif qbuf != "fair":
        n += f"_q{qbuf}"
    if dgram:
        n += f"_d{dgram}"
    if diag:
        n += "_diag"
    return n


RAW_SYSTEMS = ("baseline_sig", "kem_auth_raw")


def fw_variants(fwset):
    """(system, mac, qbuf, diag, dgram) firmware variants of a build set."""
    if fwset == "base":
        v = [(s, m, "fair", 0, 0) for s in SYSTEMS for m in MACS]
        v += [(s, m, "stock", 0, 0) for s in RAW_SYSTEMS for m in MACS]
    elif fwset == "D":
        v = [(s, m, "fair", 1, 0) for s in RAW_SYSTEMS for m in MACS]
        v += [(s, m, q, 0, 0) for q in D_QBUFS for s in RAW_SYSTEMS for m in MACS]
        v += [(s, m, "fair", 0, d) for d in D_DGRAMS for s in RAW_SYSTEMS for m in MACS]
    elif fwset == "D2":
        v = [(s, m, "stock", 0, D2_DGRAM) for s in RAW_SYSTEMS for m in MACS]
    elif fwset == "F":
        v = [(s, m, "fair", 0, MESH_DGRAM[s]) for s in F_SYSTEMS for m in MACS]
    elif fwset == "G":
        v = [("kem_auth_pqfrag", m, "fair", 0, 0) for m in MACS]
    elif fwset == "H":
        v = [(s, m, "fair", 0, MESH_DGRAM[s]) for s in F_SYSTEMS for m in MACS]
    elif fwset == "H47o":
        v = [(s, "tsch", "fair", 0, MESH_DGRAM[s]) for s in F_SYSTEMS]
    elif fwset == "E47":
        v = [(s, "tsch", "fair", 0, 0) for s in SYSTEMS]
    elif fwset == "I1":
        v = [(s, "tsch", "fair", 0, I1_DGRAM[s]) for s in I1_SYSTEMS]
    elif fwset == "I2":
        v = [(s, "tsch", "fair", 0, MESH_DGRAM[s]) for s, _adm in I2_RUNS]
    elif fwset == "I2diag":
        # Phase 4.7a: I2 burst-mode recovery, (c) with the queue / transmission probe.
        v = [("kem_auth_pqfrag", "tsch", "fair", 1, MESH_DGRAM["kem_auth_pqfrag"])]
    elif fwset == "I1diag":
        # Phase 4.7a: I1 multi-hop burst failure of (a), diagnosis logs.
        v = [(s, "tsch", "fair", 1, I1_DGRAM[s]) for s in I1_DIAG_SYSTEMS]
    elif fwset == "Hdiag47":
        # Phase 4.7a: Hdiag with the PQCW_FIX47 fixes (validation of the fix).
        v = [(s, "tsch", "fair", 1, MESH_DGRAM[s]) for s, _adm in HDIAG_RUNS]
    elif fwset == "H47":
        # Phase 4.7a: Experiment H TSCH firmware with the PQCW_FIX47 fixes.
        v = [(s, "tsch", "fair", 0, MESH_DGRAM[s]) for s in F_SYSTEMS]
    elif fwset == "Gdiag":
        v = [("kem_auth_pqfrag", m, "fair", 1, 0) for m in MACS]
    elif fwset == "Hdiag":
        # Phase 4.7a: H mesh firmware + PQCW_TSD sampler and RPL/6LoWPAN INFO logs.
        v = [(s, "tsch", "fair", 1, MESH_DGRAM[s]) for s, _adm in HDIAG_RUNS]
    elif fwset == "Fdiag":
        # Mesh firmware with uIP statistics and RPL/6LoWPAN INFO logs (Section 10 diagnosis).
        v = [(s, "csma", "fair", 1, MESH_DGRAM[s]) for s in F_SYSTEMS]
        v += [(s, "tsch", "fair", 1, MESH_DGRAM[s]) for _scen, s in F_DIAG_TSCH_RUNS]
    else:
        sys.exit(f"unknown firmware set {fwset}")
    return v


def build_j2_nx(log):
    """J2: mesh ephemeral builds with the neighbour Rx exclusion
    (PQCW_EPH_NBR_EXCL=1, docs/ARCHITECTURE.md Section 2.6.8)."""
    node = os.path.join(ROOT, "src", "node")
    for s in J0_SYSTEMS:
        dgram = MESH_DGRAM[s]
        subprocess.run(["make", "TARGET=cooja", "clean"], cwd=node, stdout=log, stderr=log)
        cmd = ["make", "-j8", "TARGET=cooja", "pqc-node.cooja", f"PQCW_CFG={s}", "PQCW_MAC=tsch",
               "PQCW_QBUF=fair", "PQCW_DIAG=1", "PQCW_FIX47=1", "PQCW_QPROBE=1", "PQCW_UALOG=1",
               "PQCW_BURST=0", "PQCW_EPH=1", "PQCW_EPH_NBR_EXCL=1", "PQCW_MESH=1"]
        if dgram:
            cmd.append(f"PQCW_RAW_DGRAM={dgram}")
        if subprocess.run(cmd, cwd=node, stdout=log, stderr=log).returncode != 0:
            sys.exit(f"firmware build failed: j2 nx {s}")
        dst = os.path.join(FW_DIR, fw_name(s, "tsch", "fair", 1, dgram) + "_mesh_j2ephnx.cooja")
        os.replace(os.path.join(node, "build", "cooja", "pqc-node.cooja"), dst)
        print("built", os.path.relpath(dst, ROOT))


def build_j0(log, tag="j0"):
    """Phase 4.7b smoke firmware: (c) / (d), chain and mesh, b0 / b8 / eph
    (tag j0: Stage 1 design; j1: early release, offset rotation, storm
    diagnostics, docs/ARCHITECTURE.md Section 2.6.7)."""
    node = os.path.join(ROOT, "src", "node")
    for mesh in (0, 1):
        for s in J0_SYSTEMS:
            for mode in J0_MODES:
                dgram = MESH_DGRAM[s] if mesh else 0
                subprocess.run(["make", "TARGET=cooja", "clean"], cwd=node, stdout=log, stderr=log)
                cmd = ["make", "-j8", "TARGET=cooja", "pqc-node.cooja", f"PQCW_CFG={s}",
                       "PQCW_MAC=tsch", "PQCW_QBUF=fair", "PQCW_DIAG=1", "PQCW_FIX47=1",
                       "PQCW_QPROBE=1", "PQCW_UALOG=1",
                       f"PQCW_BURST={8 if mode == 'b8' else 0}",
                       f"PQCW_EPH={1 if mode == 'eph' else 0}"]
                if dgram:
                    cmd.append(f"PQCW_RAW_DGRAM={dgram}")
                if mesh:
                    cmd.append("PQCW_MESH=1")
                r = subprocess.run(cmd, cwd=node, stdout=log, stderr=log)
                if r.returncode != 0:
                    sys.exit(f"firmware build failed: {tag} {s} {mode} mesh={mesh}")
                sfx = (f"_mesh_{tag}" if mesh else f"_{tag}") + mode
                dst = os.path.join(FW_DIR, fw_name(s, "tsch", "fair", 1, dgram) + sfx + ".cooja")
                os.replace(os.path.join(node, "build", "cooja", "pqc-node.cooja"), dst)
                print("built", os.path.relpath(dst, ROOT))


def build_firmware(fwset="base"):
    os.makedirs(FW_DIR, exist_ok=True)
    if fwset in ("J0", "J1", "J2"):
        with open(os.path.join(ROOT, "logs", f"fw_build_{fwset}.log"), "w") as log:
            build_j0(log, fwset.lower())
            if fwset == "J2":
                build_j2_nx(log)
        return
    node = os.path.join(ROOT, "src", "node")
    log = open(os.path.join(ROOT, "logs", f"fw_build_{fwset}.log"), "w")
    bursts = (BURSTS if fwset in ("I1", "I2") else [0, 4] if fwset == "I1diag"
              else I2_DIAG_BURSTS if fwset == "I2diag" else [None])
    for (s, m, q, diag, dgram), burst in ((v, b) for v in fw_variants(fwset) for b in bursts):
        subprocess.run(["make", "TARGET=cooja", "clean"], cwd=node, stdout=log, stderr=log)
        cmd = ["make", "-j8", "TARGET=cooja", "pqc-node.cooja", f"PQCW_CFG={s}",
               f"PQCW_MAC={m}", f"PQCW_QBUF={q}", f"PQCW_DIAG={diag}"]
        if dgram:
            cmd.append(f"PQCW_RAW_DGRAM={dgram}")
        if fwset.endswith("47") or fwset in ("H47o", "E47", "I1", "I2", "I1diag", "I2diag"):
            cmd.append("PQCW_FIX47=1")
        if fwset == "I2diag":
            cmd.append("PQCW_QPROBE=1")
        if fwset == "H47o":
            cmd.append("PQCW_FIX_FAILED=0")
        if burst is not None:
            cmd.append(f"PQCW_BURST={burst}")
        if fwset.startswith("F") or fwset.startswith("H") or fwset in ("I2", "I2diag"):
            cmd.append("PQCW_MESH=1")
        r = subprocess.run(cmd, cwd=node, stdout=log, stderr=log)
        if r.returncode != 0:
            sys.exit(f"firmware build failed: {s} {m} {q} (logs/fw_build_{fwset}.log)")
        sfx = FW_SUFFIX.get(fwset, "")
        if burst is not None:
            sfx = {"I2": "_mesh47", "I2diag": "_mesh47q"}.get(fwset, "_p47") + f"b{burst}"
        dst = os.path.join(FW_DIR, fw_name(s, m, q, diag, dgram) + sfx + ".cooja")
        os.replace(os.path.join(node, "build", "cooja", "pqc-node.cooja"), dst)
        print("built", os.path.relpath(dst, ROOT))


# --------------------------------------------------------------------------
# Job matrix
# --------------------------------------------------------------------------
def job(exp, scen, system, mac, hops, prr, seed, qbuf="fair", init_cmds=(), atk_cmds=(),
        prr_schedule=None, timeout=None, diag=0, dgram=0):
    name = f"{scen}_{system}_{mac}_h{hops}_p{int(round(prr * 100))}_s{seed}"
    return dict(exp=exp, scen=scen, system=system, mac=mac, hops=hops, prr=prr, seed=seed,
                qbuf=qbuf, init_cmds=list(init_cmds), atk_cmds=list(atk_cmds),
                prr_schedule=prr_schedule, name=name, timeout=timeout or SIM_TIMEOUT[mac],
                diag=diag, dgram=dgram)


def matrix(exp, seeds):
    jobs = []
    if exp in ("A", "pilot"):
        for seed in seeds:
            for mac in MACS:
                for hops in HOPS:
                    for prr in PRRS:
                        for s in SYSTEMS:
                            jobs.append(job("A", "main", s, mac, hops, prr, seed))
    elif exp == "B":
        for seed in seeds:
            for mac in MACS:
                for s in SYSTEMS:
                    q = "stock" if s in ("baseline_sig", "kem_auth_raw") else "fair"
                    jobs.append(job("B", "stock", s, mac, 1, 1.0, seed, qbuf=q))
    elif exp == "C":
        for seed in seeds:
            for mac in MACS:
                for atk, scen in ((1, "atk_reject"), (2, "atk_tamper"), (3, "atk_both")):
                    jobs.append(job("C", scen, "full_adaptive", mac, 3, 1.0, seed,
                                    init_cmds=["restart 2"], atk_cmds=[f"atk {atk}"]))
            for scen, extra in (("adapt", []), ("fixed1024", ["fix 2"])):
                jobs.append(job("C", scen, "full_adaptive", "csma", 3, 1.0, seed,
                                init_cmds=[f"rekey {ADAPT_REKEYS} {ADAPT_GAP_S}",
                                           f"batt {ADAPT_BATT_E0_J} {ADAPT_BATT_STEP_J}"] + extra,
                                prr_schedule=ADAPT_PRR_SCHEDULE, timeout=ADAPT_SIM_TIMEOUT))
    elif exp == "A1152":
        # Experiment A cells of the RAW baselines (a, b) with the MTU-safe 1152-byte
        # datagram (Phase 4.6). The 5-hop cells are experiment D (scenario d1152).
        for seed in seeds:
            for mac in MACS:
                for hops in HOPS:
                    if hops == 5:
                        continue
                    for prr in PRRS:
                        for s in RAW_SYSTEMS:
                            jobs.append(job("A1152", "d1152", s, mac, hops, prr, seed,
                                            dgram=1152))
    elif exp == "Ddiag":
        # Root-cause diagnosis: 5 hops, lossless, verbose RPL/6LoWPAN logs.
        for seed in seeds:
            for mac in MACS:
                for s in RAW_SYSTEMS:
                    jobs.append(job("Ddiag", "diag", s, mac, 5, 1.0, seed, diag=1))
    elif exp == "D":
        # Buffer sensitivity (QUEUEBUF 32/64) and MTU-aware RAW datagram size.
        for seed in seeds:
            for mac in MACS:
                for s in RAW_SYSTEMS:
                    for q in D_QBUFS if seed <= D_QBUF_SEEDS else ():
                        jobs.append(job("D", f"q{q}", s, mac, 5, 1.0, seed, qbuf=q))
                    for d in D_DGRAMS:
                        jobs.append(job("D", f"d{d}", s, mac, 5, 1.0, seed, dgram=d))
                        jobs.append(job("D", f"d{d}", s, mac, 5, 0.85, seed, dgram=d))
    elif exp == "Areg":
        # Regression of the Phase 4.5 firmware against Experiment A cells.
        for seed in seeds:
            for mac in MACS:
                for hops in (1, 3):
                    for s in SYSTEMS:
                        jobs.append(job("Areg", "main", s, mac, hops, 0.85, seed))
    elif exp == "F":
        for seed in seeds:
            for mac in MACS:
                for scen, win in MESH_WINDOWS[mac].items():
                    if mac == "tsch" and seed > F_TSCH_SEEDS:
                        continue
                    for s in F_SYSTEMS:
                        t = mesh_timing(mac, win)
                        j = job("F", scen, s, mac, 0, MESH_RX, seed, dgram=MESH_DGRAM[s],
                                timeout=t["timeout"])
                        j.update(name=f"{scen}_{s}_{mac}_s{seed}", mesh=True, heap="768M",
                                 window=win, wall=MESH_WALL_S[mac])
                        jobs.append(j)
    elif exp == "Fdiag":
        # Re-run selected CSMA mesh runs with the diagnosis firmware and full mote logs.
        for seed in seeds:
            for mac, runs in (("csma", F_DIAG_RUNS), ("tsch", F_DIAG_TSCH_RUNS)):
                for scen, s in runs:
                    t = mesh_timing(mac, MESH_WINDOWS[mac][scen])
                    j = job("Fdiag", scen, s, mac, 0, MESH_RX, seed, dgram=MESH_DGRAM[s],
                            timeout=t["timeout"], diag=1)
                    j.update(name=f"{scen}_{s}_{mac}_s{seed}", mesh=True, heap="768M",
                             window=MESH_WINDOWS[mac][scen], wall=MESH_WALL_S[mac])
                    jobs.append(j)
    elif exp == "D2":
        # Stock buffers (8) with buffer-aware RAW datagrams (<= 6 fragments).
        for seed in seeds:
            for mac in MACS:
                for s in RAW_SYSTEMS:
                    jobs.append(job("D2", f"s{D2_DGRAM}", s, mac, 1, 1.0, seed, qbuf="stock",
                                    dgram=D2_DGRAM))
                    jobs.append(job("D2", f"s{D2_DGRAM}", s, mac, 5, 0.85, seed, qbuf="stock",
                                    dgram=D2_DGRAM))
    elif exp == "G":
        for seed in seeds:
            if seed > G_SEEDS:
                continue
            for mac in MACS:
                for scen, guard, atk in G_SCENARIOS:
                    j = job("G", scen, "kem_auth_pqfrag", mac, 3, 1.0, seed,
                            init_cmds=["restart 2", f"rekey {G_REKEYS} {G_GAP_S}"],
                            atk_cmds=[f"atk {atk}"] if atk else [],
                            timeout=G_SIM_TIMEOUT[mac])
                    j.update(fwsfx="_p46", all_cmds=[f"guard {guard}"] if guard else [])
                    jobs.append(j)
    elif exp == "Gdiag":
        for mac, seed in GDIAG_RUNS:
            j = job("Gdiag", "guard_atk", "kem_auth_pqfrag", mac, 3, 1.0, seed,
                    init_cmds=["restart 2", f"rekey {G_REKEYS} {G_GAP_S}"],
                    atk_cmds=["atk 12"], timeout=G_SIM_TIMEOUT[mac], diag=1)
            j.update(fwsfx="_p46", all_cmds=["guard 1"])
            jobs.append(j)
    elif exp == "H":
        for seed in seeds:
            if seed > H_SEEDS:
                continue
            for mac in MACS:
                scen = "storm"
                win = MESH_WINDOWS[mac][scen]
                for s, adm in H_RUNS:
                    extra = H_ADM_EXTRA_S[mac] if adm else 0
                    t = mesh_timing(mac, win, extra)
                    tag = s + ("_adm" if adm else "")
                    j = job("H", scen, s, mac, 0, MESH_RX, seed, dgram=MESH_DGRAM[s],
                            timeout=t["timeout"])
                    j.update(name=f"{scen}_{tag}_{mac}_s{seed}", mesh=True, heap="768M",
                             window=win, wall=MESH_WALL_S[mac], fwsfx="_mesh46",
                             all_cmds=["adm 1"] if adm else [], adm=adm, storm_extra=extra)
                    jobs.append(j)
    elif exp in ("H47o", "F47"):
        # H47o: the Experiment H TSCH runs with the Orchestra fix only. F47: the
        # Experiment F TSCH storm (= Experiment H TSCH without admission) on the
        # fixed firmware.
        sfx = "_mesh47o" if exp == "H47o" else "_mesh47"
        runs = H_RUNS if exp == "H47o" else [(x, 0) for x in F_SYSTEMS]
        for seed in seeds:
            if seed > H_SEEDS:
                continue
            for s, adm in runs:
                mac, scen = "tsch", "storm"
                win = MESH_WINDOWS[mac][scen]
                extra = H_ADM_EXTRA_S[mac] if adm else 0
                t = mesh_timing(mac, win, extra)
                tag = s + ("_adm" if adm else "")
                j = job(exp, scen, s, mac, 0, MESH_RX, seed, dgram=MESH_DGRAM[s],
                        timeout=t["timeout"])
                j.update(name=f"{scen}_{tag}_{mac}_s{seed}", mesh=True, heap="768M",
                         window=win, wall=MESH_WALL_S[mac], fwsfx=sfx,
                         all_cmds=["adm 1"] if adm else [], adm=adm, storm_extra=extra)
                jobs.append(j)
    elif exp == "E47":
        for seed in seeds:
            for prr in E47_PRRS:
                for s in SYSTEMS:
                    j = job("E47", "sweep", s, "tsch", 3, prr, seed)
                    j.update(fwsfx="_p47")
                    jobs.append(j)
    elif exp == "Gdiag_all":
        # Phase 4.7a: every guarded, attacked Experiment G run replayed with the
        # diagnosis firmware (PQ-Frag transfer events).
        for seed in seeds:
            if seed > G_SEEDS:
                continue
            for mac in MACS:
                j = job("Gdiag_all", "guard_atk", "kem_auth_pqfrag", mac, 3, 1.0, seed,
                        init_cmds=["restart 2", f"rekey {G_REKEYS} {G_GAP_S}"],
                        atk_cmds=["atk 12"], timeout=G_SIM_TIMEOUT[mac], diag=1)
                j.update(fwsfx="_p46", all_cmds=["guard 1"])
                jobs.append(j)
    elif exp == "I1":
        for seed in seeds:
            if seed > I_SEEDS:
                continue
            for b in BURSTS:
                for hops in HOPS:
                    for prr in PRRS:
                        for s in I1_SYSTEMS:
                            j = job("I1", f"burst{b}", s, "tsch", hops, prr, seed,
                                    dgram=I1_DGRAM[s])
                            j.update(fwsfx=f"_p47b{b}", burst=b)
                            jobs.append(j)
    elif exp == "I1diag":
        for seed in seeds:
            for b in (0, 4):
                for s in I1_DIAG_SYSTEMS:
                    j = job("I1diag", f"burst{b}", s, "tsch", 3, 1.0, seed,
                            dgram=I1_DGRAM[s], diag=1)
                    j.update(fwsfx=f"_p47b{b}", burst=b)
                    jobs.append(j)
    elif exp == "I2":
        for seed in seeds:
            if seed > I_SEEDS:
                continue
            for b in BURSTS:
                for s, adm in I2_RUNS:
                    mac, scen = "tsch", "storm"
                    win = MESH_WINDOWS[mac][scen]
                    extra = H_ADM_EXTRA_S[mac] if adm else 0
                    t = mesh_timing(mac, win, extra, HDIAG_COOL_S)
                    tag = s + ("_adm" if adm else "")
                    j = job("I2", scen, s, mac, 0, MESH_RX, seed, dgram=MESH_DGRAM[s],
                            timeout=t["timeout"])
                    j.update(name=f"{scen}_{tag}_{mac}_b{b}_s{seed}", mesh=True,
                             heap="768M", window=win, wall=MESH_WALL_S[mac],
                             fwsfx=f"_mesh47b{b}", all_cmds=["adm 1"] if adm else [],
                             adm=adm, storm_extra=extra, cool=HDIAG_COOL_S, burst=b)
                    jobs.append(j)
    elif exp == "J1lst":
        # J1 firmware + link-stats trace (PQCW_LSTLOG=1): the failed J1 run
        j = job(exp, "eph", "kem_auth_pqfrag", "tsch", 5, 0.85, 1, diag=1)
        j.update(fwsfx="_j1lsteph", burst=0, tail=J0_TAIL_S)
        jobs.append(j)
    elif exp in ("J0", "J1", "J2"):
        fwt = exp.lower()
        for seed in seeds:
            if exp == "J2" and seed in (2, 3):
                # Section 2.6.8 item 1d: the failed J1 configuration
                j = job(exp, "eph", "kem_auth_pqfrag", "tsch", 5, 0.85, seed, diag=1)
                j.update(fwsfx="_j2eph", burst=0, tail=J0_TAIL_S)
                jobs.append(j)
            if seed != 1:
                continue
            for mode in J0_MODES:
                for hops in J0_HOPS:
                    for prr in J0_PRRS:
                        for s in J0_SYSTEMS:
                            j = job(exp, mode, s, "tsch", hops, prr, seed, diag=1)
                            j.update(fwsfx=f"_{fwt}{mode}", burst=8 if mode == "b8" else 0,
                                     tail=J0_TAIL_S)
                            jobs.append(j)
                for s, adm in I2_RUNS:
                    mac, scen = "tsch", "storm"
                    win = MESH_WINDOWS[mac][scen]
                    extra = H_ADM_EXTRA_S[mac] if adm else 0
                    t = mesh_timing(mac, win, extra, HDIAG_COOL_S)
                    tag = s + ("_adm" if adm else "")
                    j = job(exp, scen, s, mac, 0, MESH_RX, seed, dgram=MESH_DGRAM[s],
                            timeout=t["timeout"], diag=1)
                    j.update(name=f"{scen}_{tag}_{mac}_{mode}_s{seed}", mesh=True,
                             heap="768M", window=win, wall=MESH_WALL_S[mac],
                             fwsfx=f"_mesh_{fwt}{mode}", all_cmds=["adm 1"] if adm else [],
                             adm=adm, storm_extra=extra, cool=HDIAG_COOL_S,
                             burst=8 if mode == "b8" else 0, end_grace=2)
                    jobs.append(j)
                    if exp == "J2" and mode == "eph":
                        # neighbour Rx exclusion (PQCW_EPH_NBR_EXCL=1)
                        j = dict(j, name=f"{scen}_{tag}_{mac}_ephnx_s{seed}",
                                 fwsfx="_mesh_j2ephnx")
                        jobs.append(j)
    elif exp == "I2diag":
        for seed in seeds:
            if seed > I2_DIAG_SEEDS:
                continue
            for b in I2_DIAG_BURSTS:
                s, mac, scen = "kem_auth_pqfrag", "tsch", "storm"
                win = MESH_WINDOWS[mac][scen]
                t = mesh_timing(mac, win, 0, HDIAG_COOL_S)
                j = job("I2diag", scen, s, mac, 0, MESH_RX, seed, dgram=MESH_DGRAM[s],
                        timeout=t["timeout"], diag=1)
                j.update(name=f"{scen}_{s}_{mac}_b{b}_s{seed}", mesh=True, heap="768M",
                         window=win, wall=MESH_WALL_S[mac], fwsfx=f"_mesh47qb{b}", all_cmds=[],
                         adm=0, storm_extra=0, cool=HDIAG_COOL_S, burst=b)
                jobs.append(j)
    elif exp in ("H47", "Hdiag47"):
        # Phase 4.7a: Experiment H TSCH (4 systems, same timing, admission window
        # extension and seeds) on the fixed firmware; Hdiag47 = diagnosis runs.
        diag = exp == "Hdiag47"
        runs = HDIAG_RUNS if diag else H_RUNS
        for seed in seeds:
            if seed > H_SEEDS:
                continue
            for s, adm in runs:
                mac, scen = "tsch", "storm"
                win = MESH_WINDOWS[mac][scen]
                extra = H_ADM_EXTRA_S[mac] if adm else 0
                cool = HDIAG_COOL_S if diag else None
                t = mesh_timing(mac, win, extra, cool)
                tag = s + ("_adm" if adm else "")
                j = job(exp, scen, s, mac, 0, MESH_RX, seed, dgram=MESH_DGRAM[s],
                        timeout=t["timeout"], diag=1 if diag else 0)
                j.update(name=f"{scen}_{tag}_{mac}_s{seed}", mesh=True, heap="768M",
                         window=win, wall=MESH_WALL_S[mac], fwsfx="_mesh47",
                         all_cmds=["adm 1"] if adm else [], adm=adm, storm_extra=extra)
                if cool:
                    j["cool"] = cool
                jobs.append(j)
    elif exp == "Hdiag":
        for seed in seeds:
            for s, adm in HDIAG_RUNS:
                mac, scen = "tsch", "storm"
                win = MESH_WINDOWS[mac][scen]
                extra = H_ADM_EXTRA_S[mac] if adm else 0
                t = mesh_timing(mac, win, extra, HDIAG_COOL_S)
                tag = s + ("_adm" if adm else "")
                j = job("Hdiag", scen, s, mac, 0, MESH_RX, seed, dgram=MESH_DGRAM[s],
                        timeout=t["timeout"], diag=1)
                j.update(name=f"{scen}_{tag}_{mac}_s{seed}", mesh=True, heap="768M",
                         window=win, wall=MESH_WALL_S[mac], fwsfx="_mesh46",
                         all_cmds=["adm 1"] if adm else [], adm=adm, storm_extra=extra,
                         cool=HDIAG_COOL_S)
                jobs.append(j)
    elif exp == "E":
        for seed in seeds:
            for mac in MACS:
                for prr in E_PRRS:
                    for s in SYSTEMS:
                        jobs.append(job("E", "sweep", s, mac, 3, prr, seed))
    return jobs


# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------
RUN_TAG = ""


def run_one(j, mem_max):
    rd = os.path.join(RUNS_DIR, j["exp"] + RUN_TAG, j["name"])
    os.makedirs(rd, exist_ok=True)
    done = os.path.join(rd, "result.txt")
    if os.path.exists(done):
        return j["name"], open(done).read().strip(), 0.0
    sfx = j.get("fwsfx", MESH_SUFFIX if j.get("mesh") else "")
    fw = os.path.join(FW_DIR, fw_name(j["system"], j["mac"], j["qbuf"], j.get("diag", 0),
                                      j.get("dgram", 0)) + sfx + ".cooja")
    gen = [PY, os.path.join(ROOT, "scripts", "gen_csc.py"), "--firmware", fw,
           "--hops", str(j["hops"]), "--link-prr", str(j["prr"]), "--stab", str(STAB[j["mac"]]),
           "--timeout-s", str(j["timeout"]), "--title", j["name"],
           "-o", os.path.join(rd, "sim.csc")]
    if j.get("mesh"):
        t = mesh_timing(j["mac"], j["window"], j.get("storm_extra", 0), j.get("cool"))
        gen += ["--mesh", "--mesh-rx", str(MESH_RX), "--join-max-s", str(t["join_max"]),
                "--warm-s", str(t["warm"]), "--window-s", str(t["window"]),
                "--storm-max-s", str(t["storm_max"]), "--cool-s", str(t["cool"])]
    for c in j["init_cmds"]:
        gen += ["--init-cmd", c]
    for c in j["atk_cmds"]:
        gen += ["--atk-cmd", c]
    for c in j.get("all_cmds", ()):
        gen += ["--all-cmd", c]
    if j["prr_schedule"]:
        gen += ["--prr-schedule", j["prr_schedule"]]
    if j.get("diag"):
        gen += ["--log-all"]
    if j.get("tail"):
        gen += ["--tail-s", str(j["tail"])]
    if j.get("end_grace"):
        gen += ["--end-grace-s", str(j["end_grace"])]
    subprocess.run(gen, check=True)
    java = [JAVA, "-Xms64M", f"-Xmx{j.get('heap', '512M')}", "-XX:ReservedCodeCacheSize=64M",
            "-XX:CompressedClassSpaceSize=128M", "-XX:MaxMetaspaceSize=192M",
            "--enable-native-access=ALL-UNNAMED",
           "-Dslf4j.provider=ch.qos.logback.classic.spi.LogbackServiceProvider",
           "-cp", COOJA_JAR, "org.contikios.cooja.Main", "--no-gui", f"--contiki={CONTIKI}",
           f"--logdir={rd}", f"--random-seed={j['seed']}", os.path.join(rd, "sim.csc")]
    wall = j.get("wall", WALL_TIMEOUT_S)
    if USE_SYSTEMD:
        cmd = ["systemd-run", "--user", "--scope", "--quiet", "-p", f"MemoryMax={mem_max}",
               "-p", "MemorySwapMax=0", "timeout", str(wall)] + java
        pre = None
    else:
        # No user bus (e.g. WSLg hides it): per-process address-space limit
        # plus the MemAvailable watchdog (mem_watchdog) instead of a cgroup.
        cmd = ["timeout", str(wall)] + java
        pre = _limit_as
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


AS_LIMIT = 4 << 30           # bytes of address space per JVM (fallback mode)
MEM_FLOOR_KB = 900 * 1024     # watchdog: kill the largest JVM below this


def _have_systemd_user():
    if not shutil.which("systemd-run"):
        return False
    r = subprocess.run(["systemd-run", "--user", "--scope", "--quiet", "true"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode == 0


USE_SYSTEMD = None


def _limit_as():
    resource.setrlimit(resource.RLIMIT_AS, (AS_LIMIT, AS_LIMIT))
    os.setsid()


def _mem_available_kb():
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            return int(line.split()[1])
    return 1 << 30


def mem_watchdog(stop):
    """Kills the largest Cooja JVM of this user if MemAvailable drops below
    MEM_FLOOR_KB, so an out-of-memory condition never reaches the session."""
    while not stop.is_set():
        if _mem_available_kb() < MEM_FLOOR_KB:
            best, rss = None, 0
            for pid in os.listdir("/proc"):
                if not pid.isdigit():
                    continue
                try:
                    cmd = open(f"/proc/{pid}/cmdline", "rb").read()
                    if b"org.contikios.cooja.Main" not in cmd:
                        continue
                    r = int(open(f"/proc/{pid}/statm").read().split()[1])
                except OSError:
                    continue
                if r > rss:
                    best, rss = int(pid), r
            if best:
                print(f"watchdog: MemAvailable low, killing JVM {best}", file=sys.stderr)
                os.kill(best, signal.SIGKILL)
        stop.wait(2.0)


def run(exp, seeds, workers, mem_max, macs=None, match=None):
    global USE_SYSTEMD
    USE_SYSTEMD = _have_systemd_user()
    stop = threading.Event()
    threading.Thread(target=mem_watchdog, args=(stop,), daemon=True).start()
    jobs = [j for j in matrix(exp, seeds) if (macs is None or j["mac"] in macs)
            and (match is None or match in j["name"])]
    t0 = time.time()
    n_ok = n_fail = 0
    status = os.path.join(ROOT, "logs",
                          f"run_{exp}{RUN_TAG}{'_' + match if match else ''}.status")
    with open(status, "w") as st, cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(run_one, j, mem_max) for j in jobs]
        for i, f in enumerate(cf.as_completed(futs), 1):
            name, res, wall = f.result()
            if res.startswith("OK"):
                n_ok += 1
            else:
                n_fail += 1
            st.write(f"{i}/{len(jobs)} {name} {res.splitlines()[0]} wall={wall:.1f}s\n")
            st.flush()
        st.write(f"DONE exp={exp} jobs={len(jobs)} ok={n_ok} failed={n_fail} "
                 f"elapsed={time.time() - t0:.0f}s systemd={USE_SYSTEMD}\n")
    stop.set()
    print(f"exp={exp} jobs={len(jobs)} ok={n_ok} failed={n_fail} elapsed={time.time() - t0:.0f}s")


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------
KV = re.compile(r"(\w+)=(-?[\w.]+)")
TM_FIELDS = ["frames_tx", "frames_rx", "bytes_tx", "bytes_rx", "mac_tx_ucast", "mac_tx_fail", "e_tx_us", "e_listen_us",
             "e_crypto_us"]


def parse_log(path):
    """Returns (events, tm) where tm[(node, tag)] = dict of ints."""
    events, tm = [], {}
    if not os.path.exists(path):
        return events, tm
    for line in open(path, errors="replace"):
        parts = line.rstrip("\n").split(":", 2)
        if len(parts) != 3 or not parts[2].startswith("PQCW_"):
            continue
        t_us, nid, msg = int(parts[0]), int(parts[1]), parts[2]
        kind = msg.split(" ", 1)[0]
        kv = dict(KV.findall(msg))
        if kind == "PQCW_TM":
            tm[(nid, kv.get("tag"))] = {k: int(v) for k, v in kv.items()
                                         if k not in ("tag",) and v.lstrip("-").isdigit()}
            tm[(nid, kv.get("tag"))]["sim_us"] = t_us
        else:
            events.append((t_us, nid, kind, kv))
    return events, tm


def net_cost(tm, nodes, seq):
    b, e = f"b{seq}", f"e{seq}"
    raw = {f: 0 for f in TM_FIELDS}
    net = {f: 0.0 for f in TM_FIELDS}
    dur_us = None
    for n in nodes:
        if (n, b) not in tm or (n, e) not in tm:
            return None, None, None
        tb, te = tm[(n, b)], tm[(n, e)]
        d = te["sim_us"] - tb["sim_us"]
        dur_us = d if dur_us is None else max(dur_us, d)
        rate = None
        if (n, "r") in tm and (n, "b0") in tm and tm[(n, "b0")]["sim_us"] > tm[(n, "r")]["sim_us"]:
            r0, r1 = tm[(n, "r")], tm[(n, "b0")]
            span = r1["sim_us"] - r0["sim_us"]
            rate = {f: (r1[f] - r0[f]) / span for f in TM_FIELDS}
        for f in TM_FIELDS:
            delta = te[f] - tb[f]
            raw[f] += delta
            bg = rate[f] * d if rate else 0.0
            net[f] += max(0.0, delta - bg) if f != "e_crypto_us" else delta
    return raw, net, dur_us


def parse(exp):
    os.makedirs(RES_DIR, exist_ok=True)
    jobs = {j["name"]: j for j in matrix(exp, range(1, 21))}
    base = os.path.join(RUNS_DIR, exp)
    hs_rows, run_rows = [], []
    for name in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        j = jobs.get(name)
        if j is None:
            continue
        rd = os.path.join(base, name)
        res = open(os.path.join(rd, "result.txt")).read().split("\n")[0] \
            if os.path.exists(os.path.join(rd, "result.txt")) else "MISSING"
        events, tm = parse_log(os.path.join(rd, "COOJA.testlog"))
        nodes = list(range(1, j["hops"] + 2))
        init = j["hops"] + 1
        ready = [t for t, n, k, kv in events if k == "PQCW_READY" and n == init]
        hs_i = {int(kv["seq"]): (t, kv) for t, n, k, kv in events if k == "PQCW_HS" and n == init}
        hs_r = {}
        for t, n, k, kv in events:
            if k == "PQCW_HS" and n == 1:
                hs_r.setdefault(kv["sid"], []).append(kv)
        ctrl = {int(kv["seq"]): kv for t, n, k, kv in events if k == "PQCW_CTRL"}
        starts = {int(kv["seq"]): t for t, n, k, kv in events if k == "PQCW_START"}
        atk = [kv for t, n, k, kv in events if k == "PQCW_ATK" and "action" in kv]
        errs_r = sum(1 for t, n, k, kv in events if k == "PQCW_ERR" and n == 1)
        run_rows.append(dict(name=name, exp=exp, scen=j["scen"], system=j["system"],
                             mac=j["mac"], hops=j["hops"], prr=j["prr"], seed=j["seed"],
                             qbuf=j["qbuf"], result=res,
                             ready_s=round(ready[0] / 1e6, 1) if ready else "",
                             handshakes=len(hs_i), started=len(starts)))
        seqs = sorted(set(starts) | set(hs_i))
        if not seqs:
            seqs = [0]
        for seq in seqs:
            ti, kv_i = hs_i.get(seq, (None, {}))
            # Responder sessions with the initiator's final session id.
            kv_r = (hs_r.get(kv_i.get("sid")) or [{}])[-1] if kv_i else {}
            raw, net, dur = net_cost(tm, nodes, seq)
            c = ctrl.get(seq, {})
            row = dict(name=name, exp=exp, scen=j["scen"], system=j["system"], mac=j["mac"],
                       hops=j["hops"], prr=j["prr"], seed=j["seed"], qbuf=j["qbuf"], seq=seq,
                       run_result=res, joined=int(bool(ready)), started=int(seq in starts),
                       status_i=kv_i.get("status", "NONE"), status_r=kv_r.get("status", "NONE"),
                       success=int(kv_i.get("status") == "OK" and kv_r.get("status") == "OK"),
                       level_i=kv_i.get("level", ""), lvl0_i=kv_i.get("lvl0", ""),
                       level_r=kv_r.get("level", ""), k=kv_i.get("k", ""),
                       lat_ms=kv_i.get("lat_ms", ""), rounds_i=kv_i.get("rounds", ""),
                       rounds_r=kv_r.get("rounds", ""),
                       nack=(int(kv_i.get("nack_tx", 0)) + int(kv_r.get("nack_tx", 0)))
                       if kv_i else "",
                       rejects=kv_i.get("rejects", ""), restarts=kv_i.get("restarts", ""),
                       ignored_i=kv_i.get("ignored", ""), errors_r=errs_r,
                       cycles_i=kv_i.get("crypto_cycles", ""),
                       cycles_r=kv_r.get("crypto_cycles", ""),
                       ctrl_level=c.get("level", ""), ctrl_k=c.get("k", ""),
                       ctrl_etx_x128=c.get("etx_x128", ""), ctrl_e_rem_mj=c.get("e_rem_mj", ""),
                       ctrl_t_rk_s=c.get("t_rk_s", ""),
                       atk_forged=sum(1 for a in atk if a.get("action") == "forge_reject"),
                       atk_tampered=sum(1 for a in atk if a.get("action") == "tamper_suite"),
                       dur_ms=round(dur / 1000, 1) if dur else "")
            for f in TM_FIELDS:
                row[f + "_raw"] = raw[f] if raw else ""
                row[f + "_net"] = round(net[f], 1) if net else ""
            hs_rows.append(row)
    for fname, rows in ((f"{exp}_handshakes.csv", hs_rows), (f"{exp}_runs.csv", run_rows)):
        if rows:
            with open(os.path.join(RES_DIR, fname), "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
                w.writeheader()
                w.writerows(rows)
    print(f"parsed exp={exp}: runs={len(run_rows)} handshakes={len(hs_rows)}")


def seed_range(s):
    a, _, b = s.partition("-")
    return list(range(int(a), int(b or a) + 1))


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("action", choices=["build", "run", "parse"])
    p.add_argument("exp", nargs="?", choices=["A", "B", "C", "pilot", "Ddiag", "D", "D2", "E", "Areg", "A1152", "G", "Gdiag", "H", "Hdiag", "H47", "Hdiag47", "H47o", "F47", "E47", "Gdiag_all", "I1", "I2", "I1diag", "I2diag", "J0", "J1", "J1lst", "J2",
                                            "F", "Fdiag"])
    p.add_argument("--fwset", default="base", help="firmware set to build: base, D, D2, F, Fdiag, G or H")
    p.add_argument("--seeds", default="1-20")
    p.add_argument("--workers", type=int, default=5)
    p.add_argument("--mem-max", default="1200M")
    p.add_argument("--macs", help="comma-separated MAC filter, e.g. csma")
    p.add_argument("--match", help="run only jobs whose name contains this substring")
    p.add_argument("--tag", default="", help="suffix of the run directory (logs/runs/<exp><tag>)")
    a = p.parse_args()
    global RUN_TAG
    RUN_TAG = a.tag
    if a.action == "build":
        build_firmware(a.fwset)
    elif a.action == "run":
        run(a.exp, seed_range(a.seeds), a.workers, a.mem_max,
            a.macs.split(",") if a.macs else None, a.match)
    else:
        parse(a.exp)


if __name__ == "__main__":
    main()
