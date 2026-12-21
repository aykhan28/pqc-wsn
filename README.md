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
```

## License

To be determined.
