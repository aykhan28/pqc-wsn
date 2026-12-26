#!/usr/bin/env python3
"""ARM Cortex-M4 memory footprint of the pqc-wsn stack (Phase 4.5, Step 4).

1. Cross-compiles src/crypto, src/transport, src/adaptive, the PQClean
   "clean" ML-KEM-512/768/1024 and ML-DSA-44 sources and the footprint image
   src/m4/ with arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os
   -ffunction-sections -fdata-sections -fstack-usage -fcallgraph-info=su,
   and links them with --gc-sections against newlib-nano.
2. Attributes every input section kept in the linked image to a component
   (linker map): flash = .text + .rodata + .data initialisers, static RAM =
   .data + .bss.
3. Computes the worst-case stack depth of each protocol entry point from the
   GCC call graph (.ci) and per-function frames (.su), per system (a)-(d),
   for two primitive back-ends:
     clean     PQClean portable C, fully analysed statically;
     m4fstack  pqm4 stack-optimised Cortex-M4 implementations: the subtree of
               each ML-KEM / ML-DSA API call is replaced by the stack usage
               pqm4 measured on hardware (third_party/pqm4/benchmarks.md).
   The static analysis of the clean primitives is cross-checked against the
   hardware-measured clean values from the same table.
4. Writes experiments/results/m4_components.csv, m4_systems.csv,
   m4_stack_validation.csv and m4_fit.csv.

Usage: scripts/m4_footprint.py   (build output in build/m4fp/, git-ignored)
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
PQM4_BENCH = os.path.join(ROOT, "third_party", "pqm4", "benchmarks.md")
OUT = os.path.join(ROOT, "build", "m4fp")
RES = os.path.join(ROOT, "experiments", "results")
CC = "arm-none-eabi-gcc"
CFLAGS = ["-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft", "-Os", "-std=c99",
          "-ffunction-sections", "-fdata-sections", "-fstack-usage",
          "-fcallgraph-info=su", "-Wall", "-Wextra",
          "-I" + os.path.join(PQCLEAN, "common"), "-I" + PQCLEAN,
          "-I" + os.path.join(ROOT, "src")]
LDFLAGS = ["-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft", "-nostartfiles",
           "--specs=nano.specs", "--specs=nosys.specs", "-Wl,--gc-sections",
           "-T", os.path.join(ROOT, "src", "m4", "m4.ld")]

SCHEMES = {"ML-KEM-512": "crypto_kem/ml-kem-512", "ML-KEM-768": "crypto_kem/ml-kem-768",
           "ML-KEM-1024": "crypto_kem/ml-kem-1024", "ML-DSA-44": "crypto_sign/ml-dsa-44"}
API_PREFIX = {"ML-KEM-512": "PQCLEAN_MLKEM512_CLEAN_", "ML-KEM-768": "PQCLEAN_MLKEM768_CLEAN_",
              "ML-KEM-1024": "PQCLEAN_MLKEM1024_CLEAN_", "ML-DSA-44": "PQCLEAN_MLDSA44_CLEAN_"}
OWN = {  # component -> sources
    "Handshake core": ["crypto/handshake.c", "crypto/hkdf.c", "crypto/drbg.c",
                       "crypto/pqc_prim.c", "crypto/pqc_cost.c"],
    "KEM-Auth": ["crypto/kem_auth.c"],
    "ML-DSA baseline (SIGMA-I)": ["crypto/baseline_sig.c"],
    "PQ-Frag transport": ["transport/pqfrag.c"],
    "Policy + rate limiter": ["adaptive/policy.c", "adaptive/ratelimit.c"],
    "Admission control": ["adaptive/admission.c"],
    "Adaptive controller": ["adaptive/controller.c"],
    "Session state (1 session)": ["m4/m4_state.c"],
    "Harness (excluded)": ["m4/m4_main.c", "m4/m4_startup.c"],
}
COMMON = {"FIPS 202 / SHA-2 (shared)": ["common/fips202.c", "common/sha2.c"]}

# Systems: components (flash/RAM) and the primitive back-ends they call.
CORE = ["Handshake core", "Policy + rate limiter", "PQ-Frag transport",
        "FIPS 202 / SHA-2 (shared)", "libc (newlib-nano)", "Session state (1 session)"]
SYSTEMS = {
    "(a) baseline_sig": dict(comps=CORE + ["ML-DSA baseline (SIGMA-I)", "ML-KEM-512", "ML-DSA-44"],
                             prims=["ML-KEM-512", "ML-DSA-44"], drop_src=["crypto/kem_auth.c"]),
    "(b) kem_auth_raw": dict(comps=CORE + ["KEM-Auth", "ML-KEM-512"], prims=["ML-KEM-512"],
                             drop_src=["crypto/baseline_sig.c"]),
    "(c) kem_auth_pqfrag": dict(comps=CORE + ["KEM-Auth", "ML-KEM-512"], prims=["ML-KEM-512"],
                                drop_src=["crypto/baseline_sig.c"]),
    "(d) full_adaptive": dict(comps=CORE + ["KEM-Auth", "Adaptive controller", "Admission control", "ML-KEM-512",
                                            "ML-KEM-768", "ML-KEM-1024"],
                              prims=["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
                              drop_src=["crypto/baseline_sig.c"]),
}
# Real WSN MCUs (flash KB, RAM KB).
MCUS = {"nRF52840": (1024, 256), "CC2652R": (352, 80), "CC1352P7": (704, 144),
        "STM32F407": (1024, 192)}
ENTRIES = ["pqcw_hs_start", "pqcw_hs_input", "pqcw_hs_build_reject", "pqcw_provision_kem",
           "pqcw_provision_sig", "pqf_tx_next", "pqf_rx_on_block", "pqf_tx_on_feedback",
           "pqcw_ctrl_decide", "pqcw_rl_allow"]


def sh(cmd):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode != 0:
        sys.exit("command failed: " + " ".join(cmd) + "\n" + r.stdout[-3000:])
    return r.stdout


def compile_all():
    objs, comp_of, warnings = [], {}, 0

    def cc(src, comp, extra=()):
        nonlocal warnings
        rel = os.path.relpath(src, ROOT).replace("/", "_").replace(".c", "")
        d = os.path.join(OUT, "obj", re.sub(r"\W+", "_", comp))
        os.makedirs(d, exist_ok=True)
        o = os.path.join(d, rel + ".o")
        out = sh([CC] + CFLAGS + list(extra) + ["-c", src, "-o", o])
        warnings += out.count("warning:")
        objs.append(o)
        comp_of[o] = comp

    for comp, srcs in OWN.items():
        for s in srcs:
            cc(os.path.join(ROOT, "src", s), comp)
    for comp, srcs in COMMON.items():
        for s in srcs:
            cc(os.path.join(PQCLEAN, s), comp)
    for comp, d in SCHEMES.items():
        sd = os.path.join(PQCLEAN, d, "clean")
        for s in sorted(glob.glob(os.path.join(sd, "*.c"))):
            cc(s, comp, ["-I" + sd])
    return objs, comp_of, warnings


def link(objs):
    elf = os.path.join(OUT, "pqcw_m4.elf")
    mp = os.path.join(OUT, "pqcw_m4.map")
    sh([CC] + LDFLAGS + ["-Wl,-Map=" + mp, "-o", elf] + objs)
    return elf, mp


def parse_map(mp, comp_of):
    """Kept input sections -> {component: {text, rodata, data, bss}}."""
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


def parse_callgraph():
    """Returns (frame bytes per function, callees, defining source)."""
    frame, edges, src_of, dynamic = {}, collections.defaultdict(set), {}, set()
    for ci in glob.glob(os.path.join(OUT, "obj", "*", "*.ci")):
        tu = os.path.basename(ci)[:-3]
        txt = open(ci, errors="replace").read()
        for m in re.finditer(r'node: \{ title: "([^"]+)" label: "([^"]*)"', txt):
            title, label = m.group(1), m.group(2)
            fn = title.split(":")[-1]
            s = re.search(r"(\d+) bytes \((static|dynamic[^)]*)\)", label)
            if s:
                frame[fn] = max(frame.get(fn, 0), int(s.group(1)))
                src_of[fn] = tu
                if s.group(2) != "static":
                    dynamic.add(fn)
        for m in re.finditer(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"', txt):
            edges[m.group(1).split(":")[-1]].add(m.group(2).split(":")[-1])
    return frame, edges, src_of, dynamic


def worst_stack(fn, frame, edges, leaf_override, banned, memo, stack=()):
    """Worst-case stack (bytes) of fn: own frame + deepest callee."""
    if fn in leaf_override:
        return leaf_override[fn]
    if fn in memo:
        return memo[fn]
    if fn in stack:
        raise RuntimeError("recursion through " + fn)
    deepest = 0
    for c in edges.get(fn, ()):
        if c in banned or c == "__indirect_call":
            continue
        deepest = max(deepest, worst_stack(c, frame, edges, leaf_override, banned, memo,
                                           stack + (fn,)))
    memo[fn] = frame.get(fn, 0) + deepest
    return memo[fn]


def pqm4_stack():
    """pqm4 hardware stack table: {(scheme, impl): (keygen, op1, op2)}."""
    txt = open(PQM4_BENCH).read()
    sec = txt[txt.index("# Memory Evaluation"):txt.index("# Hashing Evaluation")]
    out = {}
    for m in re.finditer(r"^\| (ml-kem-\d+|ml-dsa-44) \| (\w+) \| ([\d,]+) \| ([\d,]+) \| ([\d,]+) \|",
                         sec, re.M):
        out[(m.group(1).upper(), m.group(2))] = tuple(int(x.replace(",", "")) for x in m.groups()[2:])
    return out


def api_ops(scheme):
    p = API_PREFIX[scheme]
    if scheme.startswith("ML-KEM"):
        return {p + "crypto_kem_keypair": 0, p + "crypto_kem_keypair_derand": 0,
                p + "crypto_kem_enc": 1, p + "crypto_kem_enc_derand": 1, p + "crypto_kem_dec": 2}
    return {p + "crypto_sign_keypair": 0, p + "crypto_sign_signature": 1,
            p + "crypto_sign_signature_ctx": 1, p + "crypto_sign_verify": 2,
            p + "crypto_sign_verify_ctx": 2}


def main():
    os.makedirs(OUT, exist_ok=True)
    objs, comp_of, nwarn = compile_all()
    elf, mp = link(objs)
    size_line = sh(["arm-none-eabi-size", elf]).strip().split("\n")[-1]
    acc = parse_map(mp, comp_of)
    frame, edges, src_of, dynamic = parse_callgraph()
    bench = pqm4_stack()
    os.makedirs(RES, exist_ok=True)

    # ---- components -------------------------------------------------------
    comps = []
    for comp in list(OWN) + list(COMMON) + list(SCHEMES) + ["libc (newlib-nano)", "other"]:
        a = acc.get(comp)
        if not a:
            continue
        comps.append(dict(component=comp, text=a["text"], rodata=a["rodata"], data=a["data"],
                          bss=a["bss"], flash=a["text"] + a["rodata"] + a["data"],
                          static_ram=a["data"] + a["bss"]))
    with open(os.path.join(RES, "m4_components.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(comps[0]))
        w.writeheader()
        w.writerows(comps)
    cmap = {c["component"]: c for c in comps}

    # ---- stack: validation of the static method --------------------------
    val = []
    for scheme in SCHEMES:
        key = (scheme, "clean")
        for fn, op in api_ops(scheme).items():
            if fn not in frame or key not in bench:
                continue
            st = worst_stack(fn, frame, edges, {}, set(), {})
            val.append(dict(scheme=scheme, api=fn.replace(API_PREFIX[scheme], ""),
                            static_clean=st, measured_clean_pqm4=bench[key][op],
                            measured_m4fstack_pqm4=bench.get((scheme, "m4fstack"), (None,) * 3)[op],
                            ratio_static_to_measured=round(st / bench[key][op], 3)))
    with open(os.path.join(RES, "m4_stack_validation.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(val[0]))
        w.writeheader()
        w.writerows(val)

    # ---- per-system flash / RAM / peak stack ------------------------------
    rows, fit = [], []
    all_prims = set(SCHEMES)
    for sysname, sd in SYSTEMS.items():
        flash = sum(cmap[c]["flash"] for c in sd["comps"] if c in cmap)
        sram = sum(cmap[c]["static_ram"] for c in sd["comps"] if c in cmap)
        banned = {fn for fn, s in src_of.items()
                  if any(s == os.path.relpath(os.path.join(ROOT, "src", x), ROOT)
                         .replace("/", "_").replace(".c", "") for x in sd["drop_src"])}
        for p in all_prims - set(sd["prims"]):
            banned |= {fn for fn in frame if fn.startswith(API_PREFIX[p])}
        for backend in ("clean", "m4fstack"):
            override = {}
            if backend == "m4fstack":
                for p in sd["prims"]:
                    for fn, op in api_ops(p).items():
                        override[fn] = bench[(p, "m4fstack")][op]
            peak, where = 0, ""
            for e in ENTRIES:
                if e not in frame or e in banned:
                    continue
                v = worst_stack(e, frame, edges, override, banned, {})
                if v > peak:
                    peak, where = v, e
            pflash = flash
            if backend == "m4fstack":
                # pqm4 code size of the scheme (.text, measured by pqm4) instead of clean.
                pflash = flash - sum(cmap[p]["flash"] for p in sd["prims"]) + \
                    sum(PQM4_TEXT[p] for p in sd["prims"])
            ram_total = sram + peak
            rows.append(dict(system=sysname, backend=backend, flash=pflash, static_ram=sram,
                             peak_stack=peak, peak_entry=where, ram_total=ram_total))
            for mcu, (fk, rk) in MCUS.items():
                fit.append(dict(system=sysname, backend=backend, mcu=mcu, flash_kb=fk, ram_kb=rk,
                                flash_pct=round(100 * pflash / (fk * 1024), 1),
                                ram_pct=round(100 * ram_total / (rk * 1024), 1)))
    for fname, data in (("m4_systems.csv", rows), ("m4_fit.csv", fit)):
        with open(os.path.join(RES, fname), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0]))
            w.writeheader()
            w.writerows(data)
    print(f"compiled {len(objs)} objects, {nwarn} warnings; image: {size_line}")
    print(f"dynamic-frame functions: {sorted(dynamic) or 'none'}")
    for r in rows:
        print(f"{r['system']:22s} {r['backend']:9s} flash={r['flash']:7d} sram={r['static_ram']:6d} "
              f"peak_stack={r['peak_stack']:6d} ({r['peak_entry']})")


# pqm4 code size (.text bytes, third_party/pqm4/benchmarks.md, "Size Evaluation").
def _pqm4_text():
    txt = open(PQM4_BENCH).read()
    sec = txt[txt.index("# Size Evaluation"):]
    out = {}
    for m in re.finditer(r"^\| (ml-kem-\d+|ml-dsa-44) \| m4fstack \| ([\d,]+) \|", sec, re.M):
        out[m.group(1).upper()] = int(m.group(2).replace(",", ""))
    return out


PQM4_TEXT = _pqm4_text()

if __name__ == "__main__":
    main()
