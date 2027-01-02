# pqc-wsn

Post-Quantum Cryptography (PQC) research and benchmarking for Wireless Sensor Networks (WSN).

## Goal

Classical public-key primitives used in WSN/IoT security (ECDH, ECDSA, RSA) are broken by
large-scale quantum computers. NIST-standardized PQC schemes (ML-KEM, ML-DSA, SLH-DSA, Falcon)
carry much larger keys, ciphertexts and signatures, and heavier computation, than
resource-constrained sensor nodes were designed for. This project:

1. Surveys the state of the art in post-quantum security for WSNs.
2. Identifies measurable, open research gaps (RAM/ROM footprint, energy, latency,
   radio bandwidth / MTU fragmentation, network-level scalability).
3. Designs, implements and benchmarks an original contribution addressing one of those gaps,
   with reproducible experiments and baselines.

## Repository Layout

| Path | Purpose |
|------|---------|
| `docs/` | Design notes, literature synthesis, methodology and results documentation |
| `src/` | Implementation sources (firmware, protocol and crypto integration code) |
| `scripts/` | Build, benchmarking, data extraction and plotting scripts |
| `experiments/` | Experiment definitions, configurations and processed results |
| `third_party/` | External dependencies (not tracked; fetched locally) |

Local-only, git-ignored directories: `logs/` (raw build/simulation/benchmark output),
`papers/` (copyrighted academic PDFs), `.venv/` (Python virtual environment).

## Isolation Principle

The workspace is fully self-contained:

- All external dependencies (crypto libraries, OS/simulator sources, toolchains) are placed
  exclusively under `./third_party/`; Python packages are installed only into `./.venv/`.
- No other repository on the host system is referenced, symlinked or included.
- Large raw outputs are kept out of version control; only scripts, configurations and
  processed results needed for reproducibility are committed.

## Documentation

| Document | Content |
|----------|---------|
| [`docs/LITERATURE_MATRIX.md`](docs/LITERATURE_MATRIX.md) | Comparative literature matrix and synthesis of common bottlenecks |
| [`docs/RESEARCH_PROPOSALS.md`](docs/RESEARCH_PROPOSALS.md) | Three ranked, gap-driven research proposals |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Unified cross-layer architecture: KEM-Auth, PQ-Frag, adaptive controller, experimental matrix |
| [`docs/RESULTS.md`](docs/RESULTS.md) | Phase 4 evaluation (20-seed multi-hop matrix, statistics, success criteria) Phase 4.5 (5-hop root cause, loss sweep, 20-node mesh, Cortex-M4 footprint) , Phase 4.6 (PQ-Frag DoS guard, re-keying admission control, baseline refresh) and Phase 4.7a (Orchestra defect diagnosis and fix, Experiment H on TSCH re-run, ablation showing that the TSCH storm recovery comes mainly from the Orchestra fix, TSCH burst-mode sub-matrix) |

Paper text extraction (PDFs in the git-ignored `papers/`, output to `logs/`):

```bash
pip install pymupdf
python scripts/extract_papers.py
```

## Getting Started

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install numpy scipy pandas matplotlib pymupdf
```

Isolated toolchain (everything under `third_party/`, git-ignored; pinned commits are listed
in `docs/ARCHITECTURE.md`, Section 5):

```bash
git clone https://github.com/contiki-ng/contiki-ng.git third_party/contiki-ng
git -C third_party/contiki-ng submodule update --init --recursive
git clone https://github.com/PQClean/PQClean.git third_party/pqclean
git clone https://github.com/mupq/pqm4.git third_party/pqm4
scripts/fetch_monocypher.sh --test   # Monocypher 4.0.3 (SHA-256 verified) -> third_party/monocypher
# Tamarin Prover 1.12.0 and Maude 3.5.1 release binaries are unpacked into
# third_party/tamarin and third_party/maude; wrappers live in third_party/bin.
```

Smoke tests:

```bash
make -C src/crypto run          # ML-KEM-512/768/1024 + ML-DSA-44 (PQClean, host)
make -C src/crypto size-m4      # Cortex-M4 code size of ML-KEM (arm-none-eabi-gcc)
scripts/cooja_smoke.sh          # 2-node headless Cooja simulation (Contiki-NG)
PATH=$PWD/third_party/bin:$PATH tamarin-prover --prove formal/smoke/kem_secrecy.spthy
python scripts/frag_calc.py     # exact 802.15.4 frame counts of handshake messages
```

Protocol stack (Phase 3):

```bash
make -C tests run                       # native unit tests: KEM-Auth, PQ-Frag, controller
make -C tests size-m4                   # Cortex-M4 code size of the protocol stack
scripts/run_cooja.sh kem_auth_pqfrag csma 1   # one 3-hop Cooja run (prebuilt firmware)
scripts/run_phase3_smoke.sh 1           # 4 systems x {CSMA, TSCH}, 3-hop chain
scripts/prove_kem_auth.sh               # Tamarin: KEM-Auth model, one lemma at a time
```

Systems (`PQCW_CFG`): `baseline_sig` (ML-KEM + ML-DSA-44), `kem_auth_raw`,
`kem_auth_pqfrag`, `full_adaptive`; MAC (`PQCW_MAC`): `csma`, `tsch` (Orchestra).

Evaluation (Phase 4; raw runs go to the git-ignored `logs/runs/`):

```bash
python scripts/run_experiments.py build              # 12 firmware variants -> build/fw/
python scripts/run_experiments.py run A --seeds 1-20 # also B (1-5) and C (1-20)
python scripts/run_experiments.py parse A            # -> experiments/results/A_*.csv
python scripts/analyze_results.py                    # statistics, tables.md, figures/
```

Cooja runs in parallel, each JVM inside a memory-limited `systemd-run --user --scope`
(fallback without a user bus: per-JVM address-space limit and a `MemAvailable` watchdog).

Phase 4.5 (root cause, loss sweep, mesh, Cortex-M4):

```bash
python scripts/run_experiments.py build --fwset D    # diagnosis, QUEUEBUF 32/64, 1152-B RAW
python scripts/run_experiments.py build --fwset D2   # stock buffers, 448-B RAW
python scripts/run_experiments.py build --fwset F    # multi-session responder (mesh)
python scripts/run_experiments.py build --fwset Fdiag # mesh with RPL/6LoWPAN diagnosis logs
python scripts/run_experiments.py run Ddiag --seeds 1-2   # verbose 5-hop diagnosis
python scripts/run_experiments.py run D --seeds 1-20      # also D2 (1-5), E (1-10), F (1-10)
python scripts/run_experiments.py parse D                 # also D2, E, Areg
python scripts/analyze_phase45.py                          # CSVs, figures 6-8
python scripts/diag_mesh.py                                # mesh diagnosis counters (Fdiag)
python scripts/m4_footprint.py                             # Cortex-M4 flash / RAM / stack
```

Phase 4.6 (PQ-Frag guard, admission control, corrected baselines):

```bash
python scripts/run_experiments.py run A1152 --seeds 1-20  # (a)/(b) 1- and 3-hop cells, 1152-B RAW
python scripts/run_experiments.py parse A1152             # Fig. 1-4 now use A1152 + D (d1152)
python scripts/run_experiments.py build --fwset G         # PQ-Frag guard + DoS adversary (chain)
python scripts/run_experiments.py build --fwset H         # mesh with counters + admission control
python scripts/run_experiments.py run G --seeds 1-20      # Experiment G (active PQ-Frag DoS)
python scripts/run_experiments.py run H --seeds 1-10      # Experiment H (storm mitigation)
python scripts/analyze_results.py                          # refreshed Phase 4 statistics, fig1-5
python scripts/analyze_phase46.py                          # CSVs, figures 9-10
```

Phase 4.7a (TSCH storm diagnosis, Orchestra fix from contiki-ng/contiki-ng PR #3355):

```bash
python scripts/run_experiments.py build --fwset Hdiag47   # diagnosis build with PQCW_FIX47=1
python scripts/run_experiments.py run Hdiag47 --seeds 1   # fix validation (storm + 600 s recovery)
python scripts/run_experiments.py build --fwset H47       # Experiment H TSCH firmware with the fixes
python scripts/run_experiments.py run H47 --seeds 1-10    # Experiment H on TSCH, re-run
python scripts/analyze_phase47a.py                         # experiments/results/phase4_7a/
python scripts/scan_orchestra_impact.py                    # impact of the defect on earlier TSCH runs
```

## License

To be determined.
