# Literature Matrix — Post-Quantum Cryptography for Wireless Sensor Networks

Status: Phase 1 (literature analysis). Corpus: 4 papers (2025–2026).
Method: full-text extraction (`scripts/extract_papers.py`), structured read-only
pre-analysis, and manual verification of every number quoted below against the paper text.
Values marked *"n.r."* are not reported in the paper.

## 1. Corpus

| ID | Reference | Venue | Type |
|----|-----------|-------|------|
| **P1** | K. Jain, A. Singh — *IHKEM: A post-quantum ready hierarchical key establishment and management scheme for wireless sensor networks* | Microprocessors and Microsystems 118, 105205 (2025) | Protocol design + simulation |
| **P2** | H. Hayouni — *Adaptive post-quantum security framework for wireless sensor networks using lightweight cryptography and context-aware key management* | The Journal of Supercomputing 81, 1426 (2025) | Framework + testbed + simulation |
| **P3** | A. Holgado-Moreno, J. Portilla, D. López-Fernández, L. Redondo — *Energy Consumption Benchmarking of Post-Quantum Cryptography on Resource-Constrained IoT Nodes* | IEEE Internet of Things Journal 13(9), 19562–19573 (2026) | Hardware energy benchmark |
| **P4** | E. Sakk, G. Xu, J. Mao, S. Wang — *Evaluating Post-Quantum Cryptography in IoT Networks: Communication, Fragmentation, and Reliability* | Future Internet 18, 316 (2026) | Analytical network model + host benchmark |

## 2. Comparative Matrix

| | **P1 (IHKEM)** | **P2 (Adaptive / CAKMS)** | **P3 (Energy benchmark)** | **P4 (Fragmentation)** |
|---|---|---|---|---|
| **Security goal** | Hierarchical (BS–CH–SN) key establishment, mutual authentication, rekeying | Adaptive key exchange + symmetric encryption, context-aware rekeying | Multilevel (L0–L3) confidentiality/authentication with periodic re-keying | KEM key exchange + signature cost analysis |
| **PQC algorithms** | None evaluated (Kyber, Dilithium, Falcon, Raccoon named as future drop-in) | FrodoKEM-640/976/1344 (+ non-standard "1344+", runtime n=768); symmetric: PRESENT, LW-AES-80, AES-128/192 | Kyber-512 (NIST L1), Falcon-512, AES-256 | ML-KEM-512/768/1024, ML-DSA-44, Falcon-512, SPHINCS+-SHA2-128f-simple |
| **Classical baseline** | RB, Singh & Jain, Khah et al., SEE2PK (all symmetric/classical KM) | Static ECC + symmetric; ECDH + AES-128; HKM; PQ-Sec | Plaintext (L0), AES-256 PSK (L1); no ECC baseline | RSA-2048, ECDH-P256 (sizes only) |
| **WSN/IoT layer** | Clustered topology; no MAC/PHY (first-order radio model) | IEEE 802.15.4, 6LoWPAN, clustered multi-hop | IEEE 802.15.4 (AES-128 link security), 6LoWPAN, IPv6, RPL, UDP, custom app protocol | Analytical: BLE (247 B), IEEE 802.15.4 (127 B), LoRa (51/222 B) |
| **Platform / simulator** | NS-2.35, 500 nodes, 1000×1000 m² | Cortex-M4 @ 48 MHz, 64 KB RAM, 256 KB flash; RIOT OS; Cooja/Contiki, NS-3, MATLAB; RPi 4 BS | 4 × EFR32MG12 (Cortex-M4 @ 38.4 MHz, 256 kB RAM), Contiki-NG 4.9, physical testbed | Python + liboqs 0.15.0 on a general-purpose host |
| **RAM / ROM** | ~20–25 % less memory than RB (no absolute bytes) | FrodoKEM 12 KB RAM / 32 KB flash; total 4.8 KB vs. 52–60 KB reported in different sections | Not measured (author-stated) | n.r. |
| **Latency / cycles** | n.r. (O(1) only) | FrodoKEM-640: 18.5 ms (Table 9) vs. 28–32 ms (Table 11); key establishment 78–159 ms for 50–500 nodes | Not measured (author-stated); Falcon keygen/sign dominant | Host: ML-KEM ops ≈ 17–49 µs; modeled 802.15.4 airtime 50.2/72.7/100.4 ms (ML-KEM-512/768/1024) |
| **Energy** | ~15–20 % less than RB (radio model only) | FrodoKEM handshake 1.92 mJ vs. 0.82 mJ ECDH+AES; +5–7 % vs. static ECC; abstract claims −14 % | Full PQC (L3) < 1 % battery-lifetime reduction (~1 h on 1000 mAh) | Modeled radio TX only: 5.0/7.3/10.0 mJ at 100 mW |
| **Comm. overhead / fragmentation** | ~3 % higher than RB; 32-byte keys assumed | FrodoKEM-640 key listed as "961 bytes"; fragmentation not measured | PQC messages exceed the 659-byte application packet limit → second packet; 6LoWPAN fragments not counted | 802.15.4: 13/18/25 frames for ML-KEM-512/768/1024 vs. 1 for ECDH; LoRa-51: up to 62 packets |
| **PDR / duty cycle** | Not evaluated | PDR 95.9–98.2 % (50–500 nodes); duty cycle n.r. | Not evaluated | Analytical only: P = 0.99^N → 0.878/0.835/0.778 on 802.15.4 |
| **Reproducibility** | No seeds, run counts, or artifacts | No seeds, CIs, or artifacts; conflicting configurations | 10 samples per (scenario, level); library and MAC config n.r. | 500 runs for encaps timing; handshake timings single-run |
| **Key open gaps** | No PQC actually instantiated; no 802.15.4 MTU/fragmentation; unprotected nonces in CH–SN key derivation; no formal verification | FrodoKEM sizes (9,616 B pk / 9,720 B ct) inconsistent with reported footprints and timings; no ML-KEM/ML-DSA baseline; no fragmentation measurement; internal contradictions | Single-hop lab scale; no RAM/ROM/latency; no PDR or fragmentation; very high idle baseline masks relative PQC cost; no classical asymmetric baseline | No MCU, no simulator, no MAC/retransmission; raw 127-B frame used instead of net payload; independent-loss model; authenticated handshake (certificates/signatures) not modeled |

## 3. Cross-Cutting Technical Synthesis

### 3.1 The 127-byte IEEE 802.15.4 frame is the binding constraint
The IEEE 802.15.4 PHY payload is 127 bytes. After the MAC header and FCS, optional
link-layer security (auxiliary header + MIC), and the 6LoWPAN fragmentation header
(4 B first / 5 B subsequent fragments, payload in 8-byte units), roughly 80–100 bytes
remain per frame. A single ML-KEM-512 public key (800 B) or ciphertext (768 B) therefore
needs on the order of 9–10 frames, and an ML-DSA-44 signature (2,420 B) roughly 25–30.
P4 computed frame counts with the raw 127-byte frame and so **underestimates** fragment
counts; P2 lists FrodoKEM-640 as 961 bytes, whereas the specification gives a 9,616-byte
public key and a 9,720-byte ciphertext (≈ 100+ frames each way). No paper in the corpus
measures fragmentation on a real or emulated 802.15.4/6LoWPAN stack.

### 3.2 Fragmentation amplifies loss, latency and energy non-linearly
With per-frame delivery probability *p* and *N* fragments, a handshake without
fragment-level recovery succeeds with probability ≈ *p^N*, and 6LoWPAN discards the whole
datagram when any fragment is lost. P4 shows the effect analytically (0.778 for ML-KEM-1024
at *p* = 0.99) but ignores retransmissions, MAC contention, bursty loss, multi-hop
forwarding and reassembly-buffer exhaustion. P3 and P2 operate real 6LoWPAN stacks but
report neither fragment counts nor fragment loss. **Network-level behaviour of PQC
handshakes in multi-hop, duty-cycled 802.15.4 networks is the largest unmeasured area.**

### 3.3 Computation is no longer the bottleneck; airtime and signatures are
On Cortex-M4-class MCUs, ML-KEM is fast enough for occasional key establishment; P3 finds
that Falcon key generation and signing dominate the PQC energy cost, while KEM-only
confidentiality (Level 2) costs substantially less. P4 reaches the same conclusion on a
host CPU (communication, not computation, dominates). The implication is that
**removing or amortizing signatures** and **minimizing bytes on air** are the most
effective optimizations — yet no corpus paper evaluates signature-free (KEM-authenticated)
key establishment.

### 3.4 Memory and energy reporting is incomplete or inconsistent
P3 explicitly does not measure RAM/ROM or latency; P1 reports only relative percentages;
P2 reports mutually contradictory footprints (4.8 KB to 60 KB) and timings. Radio-vs-CPU
energy decomposition (e.g., via Contiki-NG Energest) is absent everywhere. P3's < 1 %
lifetime impact is measured on nodes with an implied ~100 h battery life (≈ 10 mA average
draw); on aggressively duty-cycled nodes with multi-month lifetimes the relative PQC cost is
expected to be much larger and remains unquantified.

### 3.5 Weak protocol security analysis and reproducibility
No paper provides a machine-checked security proof (Tamarin/ProVerif). P1's CH–SN key
derivation transmits nonces without explicit protection; P2's bit-security formulas are
non-standard; P3's custom protocol and level switching are not formally analyzed and
are susceptible to downgrade/battery-drain manipulation (author-acknowledged). None of the
papers report random seeds, confidence intervals, or publish artifacts.

## 4. Gap Summary (input to `RESEARCH_PROPOSALS.md`)

| Gap | Evidence | Addressed by proposal |
|-----|----------|-----------------------|
| G1 — No empirical multi-hop measurement of PQC handshake fragmentation, PDR, latency and energy on 802.15.4/6LoWPAN (CSMA and TSCH) | P3 (single-hop, no PDR), P4 (analytical only), P2 (fragmentation not measured) | #1 |
| G2 — No fragment-aware transport optimization quantified for PQC handshakes | P4 lists mitigations only qualitatively | #1 |
| G3 — Signatures dominate cost, yet no signature-free (KEM-authenticated) WSN key establishment is instantiated and verified | P3 (Falcon dominant), P1 (no PQC instantiation), P4 | #2 |
| G4 — No formal verification of PQC WSN key establishment protocols | P1, P2, P3 | #2 |
| G5 — RAM/ROM/stack and CPU-vs-radio energy breakdown missing; relative PQC cost on low-duty-cycle nodes unknown | P3, P1, P2 | #1, #3 |
| G6 — Adaptive security-level switching not evaluated dynamically and open to downgrade/drain attacks | P3 (fixed levels only), P2 (no adversarial evaluation of adaptation) | #3 |
| G7 — No multi-seed, artifact-backed reproducibility | All | #1, #2, #3 |
