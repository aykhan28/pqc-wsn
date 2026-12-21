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
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONTIKI = os.path.join(ROOT, "third_party", "contiki-ng")
COOJA_JAR = os.path.join(CONTIKI, "tools", "cooja", "build", "install", "cooja", "lib",
                         "cooja-full.jar")
JAVA = os.path.join(ROOT, "third_party", ".gradle", "jdks", "eclipse_adoptium-25-amd64-linux.2",
                    "bin", "java")
FW_DIR = os.path.join(ROOT, "build", "fw")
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


# --------------------------------------------------------------------------
# Firmware
# --------------------------------------------------------------------------
def fw_name(system, mac, qbuf="fair"):
    return f"{system}_{mac}" + ("_stock" if qbuf == "stock" else "")


def build_firmware():
    os.makedirs(FW_DIR, exist_ok=True)
    variants = [(s, m, "fair") for s in SYSTEMS for m in MACS]
    variants += [(s, m, "stock") for s in ("baseline_sig", "kem_auth_raw") for m in MACS]
    node = os.path.join(ROOT, "src", "node")
    log = open(os.path.join(ROOT, "logs", "fw_build.log"), "w")
    for s, m, q in variants:
        subprocess.run(["make", "TARGET=cooja", "clean"], cwd=node, stdout=log, stderr=log)
        r = subprocess.run(["make", "-j8", "TARGET=cooja", "pqc-node.cooja", f"PQCW_CFG={s}",
                            f"PQCW_MAC={m}", f"PQCW_QBUF={q}"], cwd=node, stdout=log, stderr=log)
        if r.returncode != 0:
            sys.exit(f"firmware build failed: {s} {m} {q} (logs/fw_build.log)")
        dst = os.path.join(FW_DIR, fw_name(s, m, q) + ".cooja")
        os.replace(os.path.join(node, "build", "cooja", "pqc-node.cooja"), dst)
        print("built", os.path.relpath(dst, ROOT))


# --------------------------------------------------------------------------
# Job matrix
# --------------------------------------------------------------------------
def job(exp, scen, system, mac, hops, prr, seed, qbuf="fair", init_cmds=(), atk_cmds=(),
        prr_schedule=None, timeout=None):
    name = f"{scen}_{system}_{mac}_h{hops}_p{int(round(prr * 100))}_s{seed}"
    return dict(exp=exp, scen=scen, system=system, mac=mac, hops=hops, prr=prr, seed=seed,
                qbuf=qbuf, init_cmds=list(init_cmds), atk_cmds=list(atk_cmds),
                prr_schedule=prr_schedule, name=name, timeout=timeout or SIM_TIMEOUT[mac])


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
    return jobs


# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------
def run_one(j, mem_max):
    rd = os.path.join(RUNS_DIR, j["exp"], j["name"])
    os.makedirs(rd, exist_ok=True)
    done = os.path.join(rd, "result.txt")
    if os.path.exists(done):
        return j["name"], open(done).read().strip(), 0.0
    fw = os.path.join(FW_DIR, fw_name(j["system"], j["mac"], j["qbuf"]) + ".cooja")
    gen = [PY, os.path.join(ROOT, "scripts", "gen_csc.py"), "--firmware", fw,
           "--hops", str(j["hops"]), "--link-prr", str(j["prr"]), "--stab", str(STAB[j["mac"]]),
           "--timeout-s", str(j["timeout"]), "--title", j["name"],
           "-o", os.path.join(rd, "sim.csc")]
    for c in j["init_cmds"]:
        gen += ["--init-cmd", c]
    for c in j["atk_cmds"]:
        gen += ["--atk-cmd", c]
    if j["prr_schedule"]:
        gen += ["--prr-schedule", j["prr_schedule"]]
    subprocess.run(gen, check=True)
    cmd = ["systemd-run", "--user", "--scope", "--quiet", "-p", f"MemoryMax={mem_max}",
           "-p", "MemorySwapMax=0", "timeout", str(WALL_TIMEOUT_S),
           JAVA, "-Xms64M", "-Xmx512M", "--enable-native-access=ALL-UNNAMED",
           "-Dslf4j.provider=ch.qos.logback.classic.spi.LogbackServiceProvider",
           "-cp", COOJA_JAR, "org.contikios.cooja.Main", "--no-gui", f"--contiki={CONTIKI}",
           f"--logdir={rd}", f"--random-seed={j['seed']}", os.path.join(rd, "sim.csc")]
    t0 = time.time()
    with open(os.path.join(rd, "cooja.log"), "w") as out:
        rc = subprocess.run(cmd, cwd=rd, stdout=out, stderr=subprocess.STDOUT).returncode
    wall = time.time() - t0
    ok = "TEST OK" in open(os.path.join(rd, "cooja.log"), errors="replace").read()
    res = "OK" if ok else f"FAILED rc={rc}"
    with open(done, "w") as f:
        f.write(f"{res}\nwall_s={wall:.1f}\n")
    return j["name"], res, wall


def run(exp, seeds, workers, mem_max):
    jobs = matrix(exp, seeds)
    t0 = time.time()
    n_ok = n_fail = 0
    status = os.path.join(ROOT, "logs", f"run_{exp}.status")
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
                 f"elapsed={time.time() - t0:.0f}s\n")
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
    p.add_argument("exp", nargs="?", choices=["A", "B", "C", "pilot"])
    p.add_argument("--seeds", default="1-20")
    p.add_argument("--workers", type=int, default=5)
    p.add_argument("--mem-max", default="1200M")
    a = p.parse_args()
    if a.action == "build":
        build_firmware()
    elif a.action == "run":
        run(a.exp, seed_range(a.seeds), a.workers, a.mem_max)
    else:
        parse(a.exp)


if __name__ == "__main__":
    main()
