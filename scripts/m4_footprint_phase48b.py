#!/usr/bin/env python3
"""Phase 4.8b ARM Cortex-M4 Flash / Static RAM / Peak Stack measurement.

Compiles and links four separate bare-metal Cortex-M4 ELFs — one per system:
  - classical          (X25519 + Ed25519, Monocypher 4.0.3, RAW 6LoWPAN)
  - hybrid             (X25519 + ML-KEM-512 KEM-Auth, PQ-Frag)
  - (a) baseline_sig   (ML-KEM-512 + ML-DSA-44, RAW 6LoWPAN)
  - (c) kem_auth_pqfrag (ML-KEM-512 KEM-Auth, PQ-Frag)

Flags: arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -Os -std=c99
       -ffunction-sections -fdata-sections -fstack-usage -fcallgraph-info=su
       linked with -Wl,--gc-sections against newlib-nano.

Outputs (all new files under experiments/results/phase4_8/):
  - experiments/results/phase4_8/m4_phase48b_systems.csv
  - experiments/results/phase4_8/m4_phase48b_components.csv
"""
import collections
import csv
import glob
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PQCLEAN = os.path.join(ROOT, "third_party", "pqclean")
MONOCYPHER = os.path.join(ROOT, "third_party", "monocypher")
PQM4_BENCH = os.path.join(ROOT, "third_party", "pqm4", "benchmarks.md")
OUT = os.path.join(ROOT, "build", "m4fp_48b")
RES = os.path.join(ROOT, "experiments", "results", "phase4_8")

CC = "arm-none-eabi-gcc"
BASE_CFLAGS = [
    "-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft", "-Os", "-std=c99",
    "-ffunction-sections", "-fdata-sections", "-fstack-usage",
    "-fcallgraph-info=su",
    "-I" + os.path.join(PQCLEAN, "common"),
    "-I" + PQCLEAN,
    "-I" + os.path.join(MONOCYPHER, "src"),
    "-I" + os.path.join(MONOCYPHER, "src", "optional"),
    "-I" + os.path.join(ROOT, "src"),
]
OWN_WARN = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]
LDFLAGS = [
    "-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft", "-nostartfiles",
    "--specs=nano.specs", "--specs=nosys.specs", "-Wl,--gc-sections",
    "-T", os.path.join(ROOT, "src", "m4", "m4.ld"),
]

CORE_OWN = [
    ("Handshake core", ["crypto/handshake.c", "crypto/hkdf.c", "crypto/drbg.c",
                        "crypto/pqc_prim.c", "crypto/pqc_cost.c"]),
    ("PQ-Frag transport", ["transport/pqfrag.c"]),
    ("Policy + rate limiter", ["adaptive/policy.c", "adaptive/ratelimit.c"]),
    ("Session state (1 session)", ["m4/m4_state_48b.c"]),
    ("Harness (excluded)", ["m4/m4_phase48b.c", "m4/m4_startup.c"]),
]

SYSTEMS = [
    dict(
        slug="classical",
        label="classical (X25519+Ed25519)",
        sys_id=2,
        defines=[
            "-DPQCW_M4_SYS=2",
            "-DPQCW_ENABLE_KEM_AUTH=0", "-DPQCW_ENABLE_SIG=0",
            "-DPQCW_ENABLE_CLASSICAL=1", "-DPQCW_ENABLE_HYBRID=0",
            "-DPQCW_ENABLE_MLKEM512=0", "-DPQCW_ENABLE_MLKEM768=0",
            "-DPQCW_ENABLE_MLKEM1024=0", "-DPQCW_ENABLE_MLDSA44=0",
            "-DPQCW_ENABLE_X25519=1", "-DPQCW_ENABLE_ED25519=1",
        ],
        proto_src=("Classical (SIGMA-I)", ["crypto/classical.c"]),
        pqclean_schemes=[],
        monocypher_srcs=["src/monocypher.c", "src/optional/monocypher-ed25519.c"],
        pqm4_prims=[],
    ),
    dict(
        slug="hybrid",
        label="hybrid (X25519+ML-KEM-512)",
        sys_id=3,
        defines=[
            "-DPQCW_M4_SYS=3",
            "-DPQCW_ENABLE_KEM_AUTH=0", "-DPQCW_ENABLE_SIG=0",
            "-DPQCW_ENABLE_CLASSICAL=0", "-DPQCW_ENABLE_HYBRID=1",
            "-DPQCW_ENABLE_MLKEM512=1", "-DPQCW_ENABLE_MLKEM768=0",
            "-DPQCW_ENABLE_MLKEM1024=0", "-DPQCW_ENABLE_MLDSA44=0",
            "-DPQCW_ENABLE_X25519=1", "-DPQCW_ENABLE_ED25519=0",
        ],
        proto_src=("Hybrid KEM-Auth", ["crypto/hybrid.c"]),
        pqclean_schemes=[("ML-KEM-512", "crypto_kem/ml-kem-512")],
        monocypher_srcs=["src/monocypher.c"],
        pqm4_prims=["ML-KEM-512"],
    ),
    dict(
        slug="baseline_sig",
        label="(a) baseline_sig (ML-KEM-512+ML-DSA-44)",
        sys_id=1,
        defines=[
            "-DPQCW_M4_SYS=1",
            "-DPQCW_ENABLE_KEM_AUTH=0", "-DPQCW_ENABLE_SIG=1",
            "-DPQCW_ENABLE_CLASSICAL=0", "-DPQCW_ENABLE_HYBRID=0",
            "-DPQCW_ENABLE_MLKEM512=1", "-DPQCW_ENABLE_MLKEM768=0",
            "-DPQCW_ENABLE_MLKEM1024=0", "-DPQCW_ENABLE_MLDSA44=1",
            "-DPQCW_ENABLE_X25519=0", "-DPQCW_ENABLE_ED25519=0",
        ],
        proto_src=("ML-DSA baseline (SIGMA-I)", ["crypto/baseline_sig.c"]),
        pqclean_schemes=[("ML-KEM-512", "crypto_kem/ml-kem-512"),
                         ("ML-DSA-44", "crypto_sign/ml-dsa-44")],
        monocypher_srcs=[],
        pqm4_prims=["ML-KEM-512", "ML-DSA-44"],
    ),
    dict(
        slug="kem_auth_pqfrag",
        label="(c) kem_auth_pqfrag (ML-KEM-512)",
        sys_id=0,
        defines=[
            "-DPQCW_M4_SYS=0",
            "-DPQCW_ENABLE_KEM_AUTH=1", "-DPQCW_ENABLE_SIG=0",
            "-DPQCW_ENABLE_CLASSICAL=0", "-DPQCW_ENABLE_HYBRID=0",
            "-DPQCW_ENABLE_MLKEM512=1", "-DPQCW_ENABLE_MLKEM768=0",
            "-DPQCW_ENABLE_MLKEM1024=0", "-DPQCW_ENABLE_MLDSA44=0",
            "-DPQCW_ENABLE_X25519=0", "-DPQCW_ENABLE_ED25519=0",
        ],
        proto_src=("KEM-Auth", ["crypto/kem_auth.c"]),
        pqclean_schemes=[("ML-KEM-512", "crypto_kem/ml-kem-512")],
        monocypher_srcs=[],
        pqm4_prims=["ML-KEM-512"],
    ),
]

API_PREFIX = {
    "ML-KEM-512": "PQCLEAN_MLKEM512_CLEAN_",
    "ML-DSA-44": "PQCLEAN_MLDSA44_CLEAN_",
}

ENTRIES = [
    "pqcw_hs_start", "pqcw_hs_input",
    "pqcw_provision_kem", "pqcw_provision_sig", "pqcw_provision_ed25519",
    "pqf_tx_next", "pqf_rx_on_block", "pqf_tx_on_feedback", "pqcw_rl_allow",
]


def sh(cmd):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode != 0:
        sys.exit("command failed: " + " ".join(cmd) + "\n" + r.stdout[-3000:])
    return r.stdout


def pqm4_tables():
    txt = open(PQM4_BENCH).read()
    mem = txt[txt.index("# Memory Evaluation"):txt.index("# Hashing Evaluation")]
    stacks = {}
    for m in re.finditer(r"^\| (ml-kem-\d+|ml-dsa-44) \| (\w+) \| ([\d,]+) \| ([\d,]+) \| ([\d,]+) \|",
                         mem, re.M):
        stacks[(m.group(1).upper(), m.group(2))] = tuple(int(x.replace(",", "")) for x in m.groups()[2:])
    sz = txt[txt.index("# Size Evaluation"):]
    texts = {}
    for m in re.finditer(r"^\| (ml-kem-\d+|ml-dsa-44) \| m4fstack \| ([\d,]+) \|", sz, re.M):
        texts[m.group(1).upper()] = int(m.group(2).replace(",", ""))
    return stacks, texts


def api_ops(scheme):
    p = API_PREFIX[scheme]
    if scheme.startswith("ML-KEM"):
        return {
            p + "crypto_kem_keypair": 0, p + "crypto_kem_keypair_derand": 0,
            p + "crypto_kem_enc": 1, p + "crypto_kem_enc_derand": 1,
            p + "crypto_kem_dec": 2,
        }
    return {
        p + "crypto_sign_keypair": 0, p + "crypto_sign_signature": 1,
        p + "crypto_sign_signature_ctx": 1, p + "crypto_sign_verify": 2,
        p + "crypto_sign_verify_ctx": 2,
    }


def parse_map(mp, comp_of):
    by_base = {os.path.basename(o): c for o, c in comp_of.items()}
    acc = collections.defaultdict(lambda: collections.Counter())
    lines = open(mp).read().split("\n")
    start = next(i for i, l in enumerate(lines) if l.startswith("Linker script and memory map"))
    pend = None
    for l in lines[start:]:
        m = re.match(r"^ (\.[\w.$]+|COMMON)\s*$", l)
        if m:
            pend = m.group(1)
            continue
        m = re.match(r"^ (\.[\w.$]+|COMMON)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)", l)
        if m:
            name, size, src = m.group(1), int(m.group(3), 16), m.group(4)
        elif pend:
            m = re.match(r"^\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)", l)
            if not m:
                pend = None
                continue
            name, size, src = pend, int(m.group(2), 16), m.group(3)
        else:
            continue
        pend = None
        if size == 0:
            continue
        kind = ("text" if name.startswith((".text", ".isr_vector", ".glue", ".init", ".fini",
                                           ".ARM.exidx", ".ARM.extab"))
                else "rodata" if name.startswith(".rodata")
                else "data" if name.startswith(".data")
                else "bss" if name.startswith((".bss", "COMMON")) else None)
        if kind is None:
            continue
        base = os.path.basename(src.split("(")[0])
        comp = by_base.get(base)
        if comp is None:
            comp = "libc (newlib-nano)" if "lib" in src else "other"
        acc[comp][kind] += size
    return acc


def parse_callgraph(obj_root):
    frame, edges, dynamic = {}, collections.defaultdict(set), set()
    for ci in glob.glob(os.path.join(obj_root, "*", "*.ci")):
        txt = open(ci, errors="replace").read()
        for m in re.finditer(r'node: \{ title: "([^"]+)" label: "([^"]*)"', txt):
            title, label = m.group(1), m.group(2)
            fn = title.split(":")[-1]
            s = re.search(r"(\d+) bytes \((static|dynamic[^)]*)\)", label)
            if s:
                frame[fn] = max(frame.get(fn, 0), int(s.group(1)))
                if s.group(2) != "static":
                    dynamic.add(fn)
        for m in re.finditer(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"', txt):
            edges[m.group(1).split(":")[-1]].add(m.group(2).split(":")[-1])
    return frame, edges, dynamic


def worst_stack(fn, frame, edges, leaf_override, memo, stack=()):
    if fn in leaf_override:
        return leaf_override[fn]
    if fn in memo:
        return memo[fn]
    if fn in stack:
        raise RuntimeError("recursion through " + fn)
    deepest = 0
    for c in edges.get(fn, ()):
        if c == "__indirect_call":
            continue
        deepest = max(deepest, worst_stack(c, frame, edges, leaf_override, memo, stack + (fn,)))
    memo[fn] = frame.get(fn, 0) + deepest
    return memo[fn]


def build_system(sd, pqm4_stacks, pqm4_texts):
    sdir = os.path.join(OUT, sd["slug"])
    odir = os.path.join(sdir, "obj")
    os.makedirs(odir, exist_ok=True)
    objs, comp_of, warnings = [], {}, 0

    def cc(src, comp, warn_flags, extra=()):
        nonlocal warnings
        rel = os.path.relpath(src, ROOT).replace("/", "_").replace(".c", "")
        d = os.path.join(odir, re.sub(r"\W+", "_", comp))
        os.makedirs(d, exist_ok=True)
        o = os.path.join(d, rel + ".o")
        out = sh([CC] + BASE_CFLAGS + sd["defines"] + list(warn_flags) + list(extra) + ["-c", src, "-o", o])
        warnings += out.count("warning:")
        objs.append(o)
        comp_of[o] = comp

    for comp, srcs in CORE_OWN + [sd["proto_src"]]:
        for s in srcs:
            wf = ["-Wall", "-Wextra", "-Werror"] if s == "m4/m4_startup.c" else OWN_WARN
            cc(os.path.join(ROOT, "src", s), comp, wf)
    for s in ["common/fips202.c", "common/sha2.c"]:
        cc(os.path.join(PQCLEAN, s), "FIPS 202 / SHA-2 (shared)", [])
    for comp, d in sd["pqclean_schemes"]:
        sdir_p = os.path.join(PQCLEAN, d, "clean")
        for s in sorted(glob.glob(os.path.join(sdir_p, "*.c"))):
            cc(s, comp, [], ["-I" + sdir_p])
    for s in sd["monocypher_srcs"]:
        cc(os.path.join(MONOCYPHER, s), "Monocypher 4.0.3", [])

    elf = os.path.join(sdir, f"{sd['slug']}.elf")
    mp = os.path.join(sdir, f"{sd['slug']}.map")
    sh([CC] + LDFLAGS + ["-Wl,-Map=" + mp, "-o", elf] + objs)
    size_out = sh(["arm-none-eabi-size", elf]).strip().split("\n")[-1]

    acc = parse_map(mp, comp_of)
    frame, edges, dynamic = parse_callgraph(odir)

    comp_rows = []
    flash_total, sram_total = 0, 0
    for comp, a in sorted(acc.items()):
        fl = a["text"] + a["rodata"] + a["data"]
        sr = a["data"] + a["bss"]
        comp_rows.append(dict(
            system=sd["label"], component=comp,
            text=a["text"], rodata=a["rodata"], data=a["data"], bss=a["bss"],
            flash=fl, static_ram=sr,
        ))
        if comp != "Harness (excluded)":
            flash_total += fl
            sram_total += sr

    # 1) Pure compiled measurement (PQClean clean + Monocypher 4.0.3, -Os -fstack-usage)
    peak_c, where_c = 0, ""
    for e in ENTRIES:
        if e in frame:
            v = worst_stack(e, frame, edges, {}, {})
            if v > peak_c:
                peak_c, where_c = v, e

    sys_rows = [dict(
        system=sd["label"],
        backend="compiled_c (-Os)",
        flash=flash_total,
        flash_source="measured (arm-none-eabi-gcc 13.2.1 -Os, linked ELF)",
        static_ram=sram_total,
        static_ram_source="measured (arm-none-eabi-gcc 13.2.1 -Os, linked ELF)",
        peak_stack=peak_c,
        peak_stack_source="measured (arm-none-eabi-gcc -fstack-usage/-fcallgraph-info=su)",
        peak_entry=where_c,
        ram_total=sram_total + peak_c,
        pqm4_compiled_locally="n/a",
        warnings=warnings,
        dynamic_frames=",".join(sorted(dynamic)) or "none",
        elf_size_raw=re.sub(r"\s+", " ", size_out.strip()),
    )]

    # 2) pqm4 m4fstack substitution for ML-KEM-512 / ML-DSA-44 (quoted from pqm4 benchmarks.md;
    #    pqm4 assembly sources are NOT compiled in this repo).
    if sd["pqm4_prims"]:
        override = {}
        pflash = flash_total
        for p in sd["pqm4_prims"]:
            for fn, op in api_ops(p).items():
                override[fn] = pqm4_stacks[(p, "m4fstack")][op]
            comp_fl = acc[p]["text"] + acc[p]["rodata"] + acc[p]["data"]
            pflash = pflash - comp_fl + pqm4_texts[p]
        peak_m, where_m = 0, ""
        for e in ENTRIES:
            if e in frame:
                v = worst_stack(e, frame, edges, override, {})
                if v > peak_m:
                    peak_m, where_m = v, e
        sys_rows.append(dict(
            system=sd["label"],
            backend="pqm4_m4fstack (quoted)",
            flash=pflash,
            flash_source="mixed: stack/core measured (-Os) + PQC .text quoted from pqm4 benchmarks.md (3d30868, NOT compiled locally)",
            static_ram=sram_total,
            static_ram_source="measured (arm-none-eabi-gcc 13.2.1 -Os, linked ELF)",
            peak_stack=peak_m,
            peak_stack_source="mixed: caller frames measured (-fstack-usage) + PQC leaf stack quoted from pqm4 benchmarks.md (3d30868, NOT compiled locally)",
            peak_entry=where_m,
            ram_total=sram_total + peak_m,
            pqm4_compiled_locally="no",
            warnings=warnings,
            dynamic_frames=",".join(sorted(dynamic)) or "none",
            elf_size_raw="pqm4_sub",
        ))
    return sys_rows, comp_rows


def main():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(RES, exist_ok=True)
    pqm4_stacks, pqm4_texts = pqm4_tables()
    all_sys, all_comp = [], []
    for sd in SYSTEMS:
        sr, cr = build_system(sd, pqm4_stacks, pqm4_texts)
        all_sys.extend(sr)
        all_comp.extend(cr)

    sys_csv = os.path.join(RES, "m4_phase48b_systems.csv")
    with open(sys_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(all_sys[0]))
        w.writeheader()
        w.writerows(all_sys)

    comp_csv = os.path.join(RES, "m4_phase48b_components.csv")
    with open(comp_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(all_comp[0]))
        w.writeheader()
        w.writerows(all_comp)

    print(f"{'System':38s} {'Backend':23s} {'Flash':>7s} {'StaticRAM':>9s} {'PeakStack':>9s} {'TotalRAM':>8s} {'Entry':16s} {'Warn':>4s}")
    for r in all_sys:
        print(f"{r['system']:38s} {r['backend']:23s} {r['flash']:7d} {r['static_ram']:9d} "
              f"{r['peak_stack']:9d} {r['ram_total']:8d} {r['peak_entry']:16s} {r['warnings']:4d}")


if __name__ == "__main__":
    main()
