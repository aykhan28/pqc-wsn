# Literature Matrix — Post-Quantum Cryptography for Wireless Sensor Networks

Status: Phase 1 (literature analysis), extended in Phase 4.8a (Section 5). Corpus: 4 papers (2025–2026), full text; Section 5: 7 further works, landing-page checks only.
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

## 5. Additional Related Work (Phase 4.8a)

Added in Phase 4.8a. Unlike the corpus of Section 1, these entries were **not** read in
full text: each was checked against its DOI / URL landing page or catalogue record, and
the "Content" column restates only what that page says (title, abstract, metadata).
"Verified" means the bibliographic data was confirmed on the publisher / registry page;
anything that could not be confirmed is marked **not verified** and left without content.

| ID | Reference | Venue / identifier | Verification | Content (from the landing page / abstract only) |
|----|-----------|--------------------|--------------|-------------------------------------------------|
| **R1** | H. Aydın — *Integrating LightSaber KEM into CoJP for Quantum-Resistant Key Distribution in 6TiSCH Networks* | The Black Sea Journal of Sciences 16(2), 527–557 (2026); DOI [10.31466/kfbd.1832635](https://doi.org/10.31466/kfbd.1832635) | Verified (DergiPark article page) | Replaces the PSK-based transport of the link-layer key K2 in CoJP (RFC 9031) by the lattice-based KEM LightSaber, with a context-bound derivation of the 128-bit AES-CCM key; PSK-based authentication is kept. Contiki-NG port, ARM Cortex-M3 board, Cooja with 30 nodes. The abstract reports notable processing / memory overhead that needs a temporary TSCH slot-duration extension (no numbers in the abstract). |
| **R2a** | J. Señor, J. Portilla, M. Portela-García — *Performance Analysis of Postquantum Cryptographic Schemes for Securing Large-Scale Wireless Sensor Networks* | IEEE Transactions on Industrial Informatics 20(10), 12339–12349 (2024); DOI [10.1109/TII.2024.3423315](https://doi.org/10.1109/TII.2024.3423315) | Verified (DOI resolved to the article record) | Simulation-based study of PQC signatures and key exchange in large WSNs with dynamic node behaviour (scalability). |
| **R2b** | J. Señor Sánchez — *Analysis and Evaluation of the Impact of Post-Quantum Cryptography at the Edge of IoT* (doctoral thesis) | Universidad Politécnica de Madrid (2024); record [oa.upm.es/81443](https://oa.upm.es/81443/), DOI 10.20868/UPM.thesis.81443 (as cited by R1) | **Partially verified**: title, author, year and institution from the UPM catalogue entry and a citation in R1; the repository page returned HTTP 403, the DOI itself was not resolved | Not filled (record not read). |
| **R3** | L. Pocero Fraile, C. Koulamas, A. Fournaris, E. Haleplidis — *KEM-based Authentication for EDHOC*, `draft-ietf-lake-authkem-edhoc` | IETF LAKE WG Internet-Draft (‑01, 2026-09-28; replaces `draft-pocero-lake-authkem-edhoc`); [datatracker](https://datatracker.ietf.org/doc/draft-ietf-lake-authkem-edhoc/) | Verified (IETF datatracker) | New EDHOC authentication method in which both parties authenticate with KEMs. Work in progress, not an RFC. |
| **R4** | D. Commey — *Post-Quantum Session Establishment for Matter over Thread: Message Size, Transport, and Protocol Options* | arXiv:2610.13026 (2026), DOI [10.48550/arXiv.2610.13026](https://doi.org/10.48550/arXiv.2610.13026); preprint, model and simulation study | Verified (arXiv abstract page) | A drop-in ML-KEM-768 / ML-DSA-44 CASE handshake grows from 1.6 kB to 22.8 kB; at 3–4 hops it takes 1.8–2.6× longer than selective-repeat block transfer; cached chains and pre-distributed ML-KEM authentication reduce it to 6.1 kB. |
| **R4b** | D. Commey — consumer-electronics PQC article, Scientific Reports (2026), DOI 10.1038/s41598-026-62968-4 (from a search snippet) | — | **Not verified** (DOI landing page returned HTTP 404) | Not filled. |
| **R5** | P. Thubert (Ed.) — *IPv6 over Low-Power Wireless Personal Area Network (6LoWPAN) Selective Fragment Recovery*, RFC 8931 | IETF Proposed Standard, November 2020; updates RFC 4944; [rfc-editor.org/info/rfc8931](https://www.rfc-editor.org/info/rfc8931) | Verified (RFC Editor) | Forwards individual fragments across a route-over mesh and recovers lost fragments end to end (recoverable fragments with acknowledgement bitmaps), with congestion control; builds on the fragment-forwarding framework of RFC 8930. |
| **R6** | M. Abbasi, F. Cardoso, P. Váz, J. Silva, P. Martins — *A Practical Performance Benchmark of Post-Quantum Cryptography Across Heterogeneous Computing Environments* | Cryptography 9(2), 32 (2025); DOI [10.3390/cryptography9020032](https://doi.org/10.3390/cryptography9020032) | Verified (MDPI article page). Note: Martins is the last author; this is the 2025 PQC paper with a Martins author found, and its identity with the intended "Martins (2025)" is an assumption | Benchmarks Kyber, NTRU, BIKE, Dilithium and Falcon at NIST levels 1/3/5 on server, laptop and IoT-class hardware; up to 12× differences between algorithms on constrained devices; naive PQC in TLS 1.3 up to 7× larger handshakes. |
| **R7** | A. S. A. Alghawli, A. Raza, A. S. Ahmed, S. H. Bakhit, M. Farman — *A coordinated post-quantum mesh and route-aware zero-trust framework for smart-grid IoT communication utilizing simulation and attack evaluation* | Frontiers in Human Dynamics 8 (2026), published 2026-09-03; DOI [10.3389/fhumd.2026.1924853](https://doi.org/10.3389/fhumd.2026.1924853) | Verified (Frontiers article page) | ML-KEM-1024 key establishment, ML-DSA-87 authentication, authenticated RPL routing and route-aware zero-trust validation; NS-3 (75 + 4 adversarial nodes, 30 seeded runs), Raspberry Pi crypto measurements, ProVerif analysis. |

### 5.1 Positioning of this work against R1–R7

- **PQ-Frag is not a new recovery principle.** It adapts the known idea of selective
  fragment / block recovery (standardised for 6LoWPAN fragments in RFC 8931, R5; also
  used as the "selective-repeat block transfer" comparison point in R4) to PQC handshake
  messages: recovery operates on k-frame UDP blocks above 6LoWPAN, with a NACK bitmap
  per handshake message (`docs/ARCHITECTURE.md` Section 2.4). The project does not
  implement or measure RFC 8931 itself (out of scope, Section 2.6), so no comparison
  with it is claimed.
- **"Joining" differs from R1.** R1 changes the CoJP network-admission step (link-layer
  key K2). This project's "joining" is the end-to-end session-key establishment after
  network admission (`docs/ARCHITECTURE.md` Section 0); the two are complementary and
  were not compared.
- **KEM-based authentication** is also the subject of R3 (EDHOC) and, among other
  options, R4 (Matter CASE). KEM-Auth (`docs/ARCHITECTURE.md` Section 1) is a separate
  protocol design for WSNs; it does not implement either.
