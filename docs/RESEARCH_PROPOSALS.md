# Research Proposals — Ranked

Derived from the gaps G1–G7 in [`LITERATURE_MATRIX.md`](LITERATURE_MATRIX.md)
(papers P1–P4). Proposals are ranked by expected impact × feasibility for a single
researcher. **#1 is the primary recommendation.**

All proposals share the following reproducibility protocol:

- Every network experiment is repeated over **≥ 20 independent random seeds**; results are
  reported as mean ± 95 % confidence interval, with distributions (box/ECDF) for latency.
- Every configuration (firmware build flags, simulation files, seeds) is version-controlled
  under `experiments/`; raw outputs stay in `logs/`, processed CSVs are committed.
- Cryptographic primitives use NIST-standardized parameter sets (FIPS 203 ML-KEM,
  FIPS 204 ML-DSA, Falcon/FN-DSA) from audited open-source implementations.

| | #1 PQ-Frag | #2 KEM-Auth WSN | #3 Duty-Cycle-Aware Adaptive PQC |
|---|---|---|---|
| Core contribution | Network-level measurement + fragment-aware transport for PQC handshakes | Signature-free, formally verified PQ key establishment for clustered WSNs | Lifetime-aware, downgrade-resistant PQC level adaptation |
| Gaps | G1, G2, G5, G7 | G3, G4, G7 | G5, G6, G7 |
| Main tools | Contiki-NG + Cooja, pqm4/PQClean | pqm4/PQClean, Tamarin, Contiki-NG + Cooja | Contiki-NG + Cooja (Energest), pqm4 |
| Novelty | High (first empirical multi-hop CSMA/TSCH study + optimization) | High (no instantiated KEM-authenticated WSN protocol in corpus) | Medium |
| Risk | Low–medium | Medium | Medium |

---

## #1 (Primary Recommendation) — PQ-Frag: Fragmentation-Aware Post-Quantum Key Establishment over Multi-Hop IEEE 802.15.4 / 6LoWPAN Networks

### Target Gap & Research Question
- **P4** quantifies fragmentation only analytically, using the raw 127-byte frame
  (underestimating fragment counts) and an independent-loss model without retransmission,
  MAC contention, multi-hop forwarding or reassembly limits.
- **P3** runs real Kyber/Falcon on Contiki-NG but in a single-room 4-node network, without
  PDR, fragment counts, latency or RAM/ROM measurement.
- **P2** claims 802.15.4 operation for FrodoKEM but never measures fragmentation, and its
  message sizes are inconsistent with the FrodoKEM specification.

**RQ1:** How do PQC handshake size (ML-KEM-512/768, ML-DSA-44, Falcon-512), hop count,
link quality and MAC layer (CSMA vs. TSCH) jointly determine handshake success rate,
completion latency, energy and impact on concurrent application traffic in a
6LoWPAN/RPL network?
**RQ2:** How much of this cost can a fragment-aware transport recover, compared with
plain 6LoWPAN fragmentation?

### Proposed Architecture & Method
1. **Handshake profiles** (bytes on air are the independent variable):
   - H0: ECDH-P256 + ECDSA-P256 (classical baseline);
   - H1: ML-KEM-512, server-authenticated with Falcon-512;
   - H2: ML-KEM-512 + ML-DSA-44;
   - H3: ML-KEM-768 + ML-DSA-44 (higher security level);
   - H4: ML-KEM-512, KEM-only (pre-provisioned static key; link to #2).
2. **Crypto cost model:** cycle counts, stack and code size measured/reproduced with
   pqm4 on Cortex-M4 and injected as calibrated CPU-busy intervals (and Energest CPU
   time) into Cooja nodes, so that compute cost and airtime are both represented.
3. **Transport variants for the large messages:**
   - T0: plain 6LoWPAN fragmentation (RFC 4944), datagram dropped on any fragment loss;
   - T1: application-layer chunking with per-chunk acknowledgement (CoAP Block-Wise,
     RFC 7959 style), avoiding IP-level fragmentation;
   - T2: selective fragment recovery (RFC 8931 style) with per-fragment ACK bitmap;
   - T3 (optimization contribution): T2 + MTU-aware message packing (e.g., splitting the
     public key and signature so that each frame is filled, header compression, and
     scheduling of fragment trains into dedicated TSCH cells for the handshake period).
4. **Network scenarios:** linear (1–6 hops) and random grid (25–100 nodes) topologies;
   Cooja UDGM-distance-loss radio with link success ratios 0.7–1.0; always-on CSMA
   and TSCH (6TiSCH minimal schedule + Orchestra); concurrent periodic sensing traffic.

### Experimental Setup & Baselines
- **Tools (all under `./third_party/`):** Contiki-NG (source tree incl. Cooja), the
  `arm-none-eabi` GNU toolchain, pqm4 / PQClean (or mlkem-native) for ML-KEM, ML-DSA and
  Falcon, micro-ecc for the ECDH/ECDSA baseline; analysis in `./.venv/` (pandas, scipy,
  matplotlib).
- **Baselines:** H0 (classical), T0 (plain fragmentation), and the analytical P4 model
  (to quantify the error of the *p^N* approximation against simulation).
- **Optional validation:** a 3–5 node real-hardware check (e.g., nRF52840 or CC2650
  class boards) if hardware becomes available; not required for the core result.

### Primary Evaluation Metrics
- Handshake success rate (%) and completion latency (median, p95) vs. hop count and
  link quality.
- Frames and bytes on air per handshake; fragment retransmissions.
- Per-node energy split into CPU / TX / RX / LPM (Energest) and radio duty cycle (%).
- PDR and latency of concurrent application traffic during handshake storms
  (e.g., network-wide re-keying).
- RAM (static + peak stack) and ROM per handshake profile.
- **Success criteria:** T3 improves 5-hop handshake success by ≥ 20 percentage points and
  reduces p95 completion latency and energy per handshake by ≥ 30 % vs. T0 at link
  success ratio 0.85; analytical model error vs. simulation reported for all profiles.

### Feasibility & Risk Assessment
- **Feasibility: high.** Contiki-NG already provides 6LoWPAN, RPL, CSMA, TSCH and
  Energest; the work is mostly integration, instrumentation and experiment automation.
  Estimated 4–6 months for one researcher.
- **Risks:**
  - Cooja "Cooja motes" run natively and do not model MCU timing → mitigated by the
    calibrated pqm4 cycle-count injection; emulated platforms (MSP430) cannot fit
    ML-DSA, which is why native motes are used.
  - Contiki-NG default uIP buffer (1280 B) and 6LoWPAN reassembly buffers must be
    enlarged for ML-DSA-44 messages (> 2.4 KB) → itself a measurable RAM-cost result.
  - Simulation-only results may be questioned by reviewers → mitigated by the optional
    small hardware validation and by publishing all artifacts.

---

## #2 — KEM-Auth WSN: Signature-Free, Formally Verified Post-Quantum Key Establishment for Clustered WSNs

### Target Gap & Research Question
- **P3** identifies Falcon key generation/signing as the dominant PQC energy cost and finds
  KEM-only security far cheaper — but KEM-only mode provides no authentication.
- **P1** proposes a "PQC-ready" BS–CH–SN hierarchy but instantiates no PQC scheme, assumes
  32-byte keys, and its CH–SN key derivation exposes nonces; no formal verification exists.
- **P2** and **P3** provide no machine-checked security analysis either.

**RQ:** Can implicit authentication via pre-provisioned static ML-KEM keys (KEMTLS-style
and PQ-EDHOC-style designs) deliver mutually authenticated, forward-secret key
establishment in a three-tier WSN with fewer bytes on air, less energy and lower latency
than signature-based PQC handshakes, while being formally verified?

### Proposed Architecture & Method
- Base station provisions each node with a static ML-KEM key pair and the CH/BS public
  keys at deployment (no certificates or signatures on the air in steady state).
- Session establishment: ephemeral ML-KEM for forward secrecy + static-KEM encapsulation
  for implicit authentication, key confirmation via MAC, HKDF-SHA-256 key schedule,
  AES-CCM or Ascon AEAD for data.
- Hierarchical rekeying: CH–SN sessions derived from the authenticated CH–BS channel;
  revocation through BS-signed (ML-DSA) broadcast only for rare management events.
- Security goals modeled and verified in **Tamarin**: mutual authentication, session-key
  secrecy, forward secrecy, KCI resistance, replay resistance; the flawed P1 derivation is
  modeled as a counterexample baseline.

### Experimental Setup & Baselines
- **Tools (`./third_party/`):** Tamarin prover (or ProVerif), pqm4 / PQClean, Contiki-NG +
  Cooja for network evaluation (reusing the #1 pipeline), `arm-none-eabi` toolchain for
  code-size and stack measurement.
- **Baselines:** (a) ML-KEM + Falcon-512 signed handshake (P3 Level 3 equivalent);
  (b) ML-KEM + ML-DSA-44; (c) classical ECDHE + ECDSA (EDHOC-like);
  (d) P1 IHKEM instantiated with ML-KEM as published.

### Primary Evaluation Metrics
- Bytes on air and 802.15.4 frames per authenticated handshake.
- Cycles, energy (CPU + radio) and end-to-end latency per handshake.
- RAM/ROM/peak stack on Cortex-M4.
- Tamarin verification result (lemmas proven, verification time).
- **Success criteria:** ≥ 40 % fewer bytes on air and ≥ 30 % less energy per
  authenticated handshake than ML-KEM + ML-DSA-44; all security lemmas proven.

### Feasibility & Risk Assessment
- **Feasibility: medium–high.** Protocol design and Tamarin modeling are intellectually
  demanding but bounded; implementation reuses standard primitives.
- **Risks:**
  - Novelty must be argued carefully against KEMTLS and PQ-EDHOC proposals in the
    broader literature → position as the first WSN-specific, hierarchical, network-evaluated
    instantiation.
  - Static-key provisioning and node-capture resilience (compromised SN static key) need
    clear scoping.
  - Tamarin modeling of KEMs requires care (e.g., modeling implicit rejection).

---

## #3 — Duty-Cycle-Aware, Downgrade-Resistant Adaptive PQC Security for Long-Lifetime WSNs

### Target Gap & Research Question
- **P3** reports < 1 % lifetime impact, but on nodes with an implied ~100 h lifetime
  (≈ 10 mA average current); the relative PQC cost on aggressively duty-cycled nodes
  with multi-month lifetimes is unknown. Security levels were fixed, never switched at runtime,
  and the authors acknowledge downgrade and battery-drain attacks on level selection.
- **P2** adapts parameters at runtime but uses non-standard parameter sets, reports
  inconsistent numbers, and does not evaluate attacks against the adaptation logic itself.

**RQ:** For low-duty-cycle WSN nodes, how do PQC algorithm choice and re-keying interval
trade off against node lifetime, and can a runtime adaptation policy reduce energy cost
without opening a downgrade/drain attack surface?

### Proposed Architecture & Method
- Energy model built from Energest traces (CPU/TX/RX/LPM) + pqm4 cycle costs, calibrated to
  datasheet currents of a representative Cortex-M4 802.15.4 SoC.
- Sweep re-keying interval, traffic rate and duty cycle (TSCH / low-power CSMA) for
  KEM-only, KEM + Falcon, KEM + ML-DSA profiles.
- Adaptive policy with authenticated (MAC-protected) context reports, a monotonic
  security floor (no downgrade below a configured minimum), hysteresis and rate limiting.
- Adversarial evaluation: forged context reports, handshake flooding to force expensive
  levels, jamming to trigger rekeying.

### Experimental Setup & Baselines
- **Tools (`./third_party/`):** Contiki-NG + Cooja (Energest), pqm4/PQClean; analysis
  in `./.venv/`.
- **Baselines:** fixed security levels (P3 Levels 1–3), P2-style unauthenticated
  context-driven adaptation, classical ECDH re-keying.

### Primary Evaluation Metrics
- Estimated node lifetime (days) for a given battery; energy per day split CPU/radio.
- Radio duty cycle (%); PDR and latency of application traffic.
- Energy drain achievable by an attacker vs. policy (attack amplification factor).
- **Success criteria:** adaptive policy achieves ≥ 15 % longer lifetime than fixed
  Level 3 with zero successful downgrades below the security floor in all attack runs.

### Feasibility & Risk Assessment
- **Feasibility: high** (largely reuses the #1 pipeline).
- **Risks:**
  - Adaptive security is a crowded topic; contribution may be judged incremental unless
    the adversarial evaluation is strong.
  - Lifetime estimates depend on calibrated current models; must be validated against
    at least one hardware measurement or published datasheet values.

---

## Recommended Sequencing
Start with **#1**: it builds the reproducible Contiki-NG/Cooja + pqm4 measurement pipeline
that #2 and #3 reuse, addresses the most clearly unmeasured problem in the corpus, and
produces a publishable result on its own. #2 can be developed in parallel at the
protocol/Tamarin level and evaluated on the #1 pipeline (profile H4).
