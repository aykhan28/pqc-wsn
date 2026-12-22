# Phase 4 and Phase 4.5 Results

> **Correction notice (Phase 4.5).** Phase 4 reported that standard 6LoWPAN (systems (a)
> and (b)) never completes a 5-hop handshake and attributed this to multi-hop fragmentation
> and hidden terminals. The Phase 4.5 root-cause analysis (Section 8) disproves that
> explanation. The collapse is caused by our RAW transport configuration: its 1200-byte
> datagrams leave no room for the 40-byte RPL source routing header that the root inserts
> at 5 hops, so RPL-Lite drops every full downward datagram before transmission. With an
> MTU-safe datagram size (1152 B), both baselines complete 100 % of the 5-hop handshakes.
> Likewise, the stock-buffer failure of Experiment B disappears with datagrams that fit the
> 8 stock queue buffers. Sections 2.1, 3, 5 and 6 are corrected accordingly; the Phase 1
> criteria are re-evaluated against the correctly configured baselines. The Phase 4
> measurements themselves are unchanged and reproduce bit-exactly (Section 8.5).

This document reports the Phase 4 evaluation of the unified PQC-WSN stack
(`docs/ARCHITECTURE.md`), Sections 1–7, and the Phase 4.5 extensions, Sections 8–12:
root-cause diagnosis of the 5-hop collapse, a channel-loss sweep, a 20-node RPL mesh with
background traffic and a re-keying storm, and the Cortex-M4 memory footprint.

Phase 4 in brief:

- 1,160 Cooja simulations in total, all of which completed (0 failed or aborted runs).
- Descriptive statistics with 95 % confidence intervals.
- Hypothesis tests with Holm-Bonferroni correction and effect sizes.
- The status of the Phase 1 success criteria (`docs/RESEARCH_PROPOSALS.md`).

Phase 4.5 adds 869 Cooja simulations (D 200, D-diagnosis 8, D2 40, E 480, regression 48,
20-node mesh 90, mesh diagnosis 3), all of which completed, and a Cortex-M4 cross-compiled
footprint analysis.

All numbers are reproducible from the committed scripts and CSV files (Section 7).
The complete per-cell and per-test tables are in
[`experiments/results/tables.md`](../experiments/results/tables.md).

## 1. Method

### 1.1 Systems

| Id | System | Transport | Buffers (`QUEUEBUF_CONF_NUM`) | ML-KEM level |
|---|---|---|---|---|
| (a) | `baseline_sig`: ephemeral ML-KEM + ML-DSA-44 signatures | Standard 6LoWPAN, ≤ 1200-byte datagrams | 24 (fair), 8 (stock, Exp. B) | 512 |
| (b) | `kem_auth_raw`: signatureless KEM-Auth | Standard 6LoWPAN, ≤ 1200-byte datagrams | 24 (fair), 8 (stock, Exp. B) | 512 |
| (c) | `kem_auth_pqfrag`: KEM-Auth + PQ-Frag | k-frame blocks, NACK bitmap | 8 (stock) | 512 |
| (d) | `full_adaptive`: KEM-Auth + PQ-Frag + adaptive controller | Controller-chosen k | 8 (stock) | Controller-chosen |

Phase 4.5 adds two correctly sized RAW variants of (a) and (b): MTU-safe 1152-byte
datagrams with 24 buffers (`d1152`) and buffer-aware 448-byte datagrams with the stock 8
buffers (`s448`), see Section 8.

The controller in (d) selects ML-KEM-1024 whenever the energy budget allows it.
With a full battery, that applies to every handshake of Experiment A.

(d) therefore buys Level-5 security at a higher byte and energy cost than (c) at Level 1.
Experiment A compares (d) with (c) for completeness, not as a like-for-like efficiency
comparison. The efficiency claim for (d) is tested in Experiment C against fixed
ML-KEM-1024.

### 1.2 Simulation setup

**Simulator and firmware**
- Cooja (Contiki-NG `b6492b2`) with native motes.
- One prebuilt firmware per system and MAC, 12 variants built with 0 warnings.
- Roles and scenarios are configured at run time over the serial line.

**Topology and radio**
- Linear chain with 40 m spacing.
- UDGM radio model: transmission range 50 m, interference range 100 m.
- Node 1 is the RPL root and the responder; node `hops + 1` is the initiator.

**Channel loss**
- The "PRR 0.85" regime is a per-link reception probability of 0.85.
- It is obtained by setting UDGM `SUCCESS_RATIO_RX` to `1 − 0.15 / (d/R)² = 0.7656`.

**Handshake trigger** (closes Phase 3 open point 1)
- The initiator polls `NETSTACK_ROUTING.node_is_reachable()` every second.
- Once the node is reachable, it waits a stabilisation delay of 15 s (CSMA) or 30 s (TSCH)
  before starting the handshake.

**MAC layers**
- CSMA: always-on radio.
- TSCH: default Orchestra rules, no extra slotframe (Phase 3 open point 2).

**Time limits**
- Per-handshake deadline: 300 s (CSMA) and 900 s (TSCH).
- Simulated-time limit per run: 900 s (CSMA) and 2,400 s (TSCH).
- The slowest observed join (TSCH, lossy channel) took 921 s; join + 30 s stabilisation + 900 s
  deadline still fits within the 2,400 s simulated-time limit.

**Seeds**
- Each seed drives both Cooja's random generator and the nodes' DRBG.

### 1.3 Energy model

The energy model closes Phase 3 open point 3. Energy is accounted per handshake for the
whole network, as the sum over all nodes.

**Background correction**
- Snapshots are taken at handshake start and end.
- Each node's background rate is measured between "initiator ready" and "handshake start",
  then subtracted from the handshake interval.

**Components**

| Component | Model |
|---|---|
| Radio TX | Energest `TRANSMIT` time × 14.4 mW (nRF52840, 0 dBm, 3 V) |
| Radio RX | Received MAC bytes, plus 8 B PHY/FCS overhead per frame, × 32 µs/B × 13.8 mW |
| CRYPTO | pqm4 Cortex-M4 cycles (initiator + responder) / 64 MHz × (1 + ε) × 10 mW |

- Raw Cooja CPU Energest is not used, because native motes do not model CPU time.
- ε = 0 is the nominal case. The band ε ∈ [0, 0.20] models flash wait states and is
  reported as `Total mJ eps=0.2` and as the hatched band in Fig. 3.
- Energest `LISTEN` is recorded but not attributed to the handshake: the CSMA radio listens
  continuously whether or not a handshake runs.

### 1.4 Statistics

| Quantity | Method |
|---|---|
| HSR (handshake success rate) | Share of runs in which both parties report `OK`; 95 % Wilson interval |
| Other metrics | Mean, median, p50 and p95 over successful handshakes; 95 % bootstrap CI of the mean (10,000 resamples) |
| HSR comparisons | Fisher exact test; effect size is the risk difference in percentage points |
| Unpaired comparisons | Mann-Whitney U; effect size is Cliff's δ |
| Adaptive vs. fixed | Wilcoxon signed-rank, paired by seed and re-key index; effect size is the matched-pairs rank-biserial r |

- Holm-Bonferroni correction is applied jointly over all 142 tests in `summary_stats.csv`.
- 111 of the 142 tests are significant at α = 0.05.

### 1.5 Run inventory

| Experiment | Runs | Handshakes | OK runs | Failed runs |
|---|---:|---:|---:|---:|
| A: 4 systems × 3 hop counts × 2 MACs × 2 channels × 20 seeds | 960 | 960 | 960 | 0 |
| B: stock buffers, 1 hop, 4 systems × 2 MACs × 5 seeds | 40 | 40 | 40 | 0 |
| C: 3 attack modes × 2 MACs × 20 seeds | 120 | 120 | 120 | 0 |
| C: adaptive and fixed-1024 re-keying, CSMA, 2 × 20 seeds | 40 | 600 | 40 | 0 |
| Total | 1,160 | 1,720 | 1,160 | 0 |

- "Failed" means the simulator run itself failed, not the handshake.
- A run is OK when its test script terminates normally.
- A handshake deadline (`FAIL_DEADLINE`) is a measured outcome, not a failed run.

**Data hygiene**
- Pilot runs and the 40 adaptive runs affected by an end-snapshot bug (fixed in
  `scripts/gen_csc.py`) were excluded and re-run.
- The excluded raw logs are kept in the git-ignored `logs/runs_pilot/` and `logs/runs_stale/`.

## 2. Experiment A: Multi-Hop and Lossy-Channel Matrix

### 2.1 Handshake success rate (Fig. 1)

| MAC | PRR | Hops | (a) | (b) | (c) | (d) |
|---|---|---|---:|---:|---:|---:|
| CSMA / TSCH | 1.00 and 0.85 | 1 | 100 | 100 | 100 | 100 |
| CSMA / TSCH | 1.00 and 0.85 | 3 | 100 | 100 | 100 | 100 |
| CSMA / TSCH | 1.00 and 0.85 | 5 | **0** | **0** | **100** | **100** |

**Outcomes are deterministic per configuration**
- Every cell is either 0/20 or 20/20 (Wilson CI [0, 16] % or [84, 100] %).
- The 5-hop collapse of standard 6LoWPAN happens even on the lossless channel.
- **Corrected root cause (Section 8):** the root never transmits the full 1200-byte M2
  datagrams. At 5 hops, RPL-Lite's source routing header is 40 B, the IPv6 packet would be
  1288 B > 1280 B, and `rpl_ext_header_srh_update()` drops it. No queue-buffer,
  reassembly or MAC drop occurs. The Phase 4 explanation (fragment loss through hidden
  terminals) was wrong.
- With MTU-safe 1152-byte datagrams, (a) and (b) complete 20/20 handshakes in every 5-hop
  cell (Section 8.3). The 5-hop HSR gap below is therefore an artefact of the RAW
  configuration, not a property of standard 6LoWPAN.

**PQ-Frag makes the difference**
- PQ-Frag completes every 5-hop handshake; its blocks are small enough that the SRH never
  matters.
- Fisher exact test: p = 1.5·10⁻¹¹, p_Holm = 1.3·10⁻⁹ for (c) vs (a) and (c) vs (b) in
  all four 5-hop cells. These tests compare against the misconfigured RAW baselines and are
  superseded by Section 8.3.
- Its selective recovery is exercised: mean NACKs per handshake are 1.35–1.75 for (c) and
  1.95–2.15 for (d) at 5 hops.

### 2.2 Latency (Fig. 2)

p95 handshake latency (ms), successful handshakes only; "–" means no successful handshake.

| MAC | PRR | Hops | (a) | (b) | (c) | (d) |
|---|---|---|---:|---:|---:|---:|
| CSMA | 1.00 | 1 | 2237 | 1189 | 1460 | 1986 |
| CSMA | 1.00 | 3 | 7877 | 3272 | 3489 | 8201 |
| CSMA | 1.00 | 5 | – | – | 7641 | 12780 |
| CSMA | 0.85 | 1 | 3197 | 1709 | 1988 | 2884 |
| CSMA | 0.85 | 3 | 9897 | 5768 | 4983 | 9683 |
| CSMA | 0.85 | 5 | – | – | 9861 | 15540 |
| TSCH | 1.00 | 1 | 12540 | 6630 | 8506 | 11450 |
| TSCH | 1.00 | 3 | 24430 | 15710 | 9654 | 13220 |
| TSCH | 1.00 | 5 | – | – | 15670 | 20780 |
| TSCH | 0.85 | 1 | 30670 | 16700 | 19000 | 26720 |
| TSCH | 0.85 | 3 | 76980 | 35130 | 33500 | 45440 |
| TSCH | 0.85 | 5 | – | – | 53340 | 79760 |

**(c) vs (a)**
- Median latency is 33–60 % lower in all 8 cells where (a) succeeds.
- Cliff's δ = −1.0 in every cell; p_Holm ≤ 5·10⁻⁶.

**(c) vs (b)**
- (c) is 10–27 % slower in median latency at 1 hop and on 3-hop CSMA: per-block pacing and
  the end-of-round exchange cost time. This is significant after Holm correction except on
  3-hop CSMA at PRR 0.85 (p_Holm = 0.80).
- On 3-hop TSCH, (c) is faster: median −37.9 % on the lossless channel (p_Holm < 10⁻⁴) and
  −16.6 % at PRR 0.85 (p_Holm = 0.13, not significant).

### 2.3 Bytes, frames and the fragmentation model (Fig. 4)

**Frames for one 1-hop handshake at ML-KEM-512, lossless channel**

| Count | (a) | (b) | (c) |
|---|---:|---:|---:|
| P4 model (payload / 127 B, no headers) | 53 | 27 | 27 |
| Analytic model (`scripts/frag_calc.py`, multi-hop headers) | 72 | 37 | 49 |
| Measured, CSMA | 73.6 | 39.8 | 49.7 |
| Measured, TSCH | 72.8 | 38.9 | 48.6 |

- The analytic model is within 1–3 frames (≤ 7 %) of the measurement.
- The header-free model of P4 underestimates the frame count by 28–46 %.

**Bytes on air relative to (a)** (cells where (a) succeeds)

| System | Bytes | Frames | p_Holm |
|---|---|---|---|
| (b) | −48.8 to −49.3 % | −45.7 to −47.2 % | ≤ 7·10⁻⁶ |
| (c) | −33.4 to −41.8 % | −28 to −33 % | ≤ 7·10⁻⁶ |

**PQ-Frag overhead relative to (b)**
- (c) transmits 15–30 % more bytes and 25–35 % more frames than (b) where (b) works.
- The cost has three sources:
  - compressed IPv6/RPL/UDP headers repeated in every single-frame chunk;
  - the 6-byte PQ-Frag header;
  - end-of-round ACK/NACK datagrams.
- PQ-Frag spends this overhead to buy lower latency under loss and independence from stock
  buffer sizes (Sections 8.3 and 8.4).

### 2.4 Energy (Fig. 3)

Mean network energy per handshake (mJ), ε = 0.

| MAC | PRR | Hops | (a) | (b) | (c) | (d) |
|---|---|---|---:|---:|---:|---:|
| CSMA | 1.00 | 1 | 9.5 | 4.5 | 6.1 | 8.3 |
| CSMA | 1.00 | 3 | 27.6 | 13.0 | 21.8 | 31.4 |
| CSMA | 1.00 | 5 | – | – | 41.8 | 58.6 |
| CSMA | 0.85 | 1 | 11.9 | 5.7 | 7.6 | 10.6 |
| CSMA | 0.85 | 3 | 38.3 | 19.4 | 28.1 | 39.5 |
| CSMA | 0.85 | 5 | – | – | 55.8 | 78.2 |
| TSCH | 1.00 | 1 | 6.7 | 2.9 | 4.2 | 5.6 |
| TSCH | 1.00 | 3 | 16.8 | 8.3 | 13.2 | 17.1 |
| TSCH | 1.00 | 5 | – | – | 22.7 | 29.2 |
| TSCH | 0.85 | 1 | 8.2 | 3.7 | 5.0 | 7.0 |
| TSCH | 0.85 | 3 | 22.8 | 11.1 | 16.9 | 23.4 |
| TSCH | 0.85 | 5 | – | – | 31.0 | 42.8 |

**Radio dominates**
- CRYPTO energy per handshake (initiator + responder, ε = 0):
  - 0.45 mJ for KEM-Auth at ML-KEM-512, (b) and (c);
  - 0.75 mJ for (d) at ML-KEM-1024;
  - 1.87 mJ for (a), dominated by ML-DSA-44 signing.
- As a share of the total: 0.7–15 % for (b)/(c), 0.9–14 % for (d) and 3.7–28 % for (a).
  The largest shares occur at 1 hop on TSCH, where radio energy is smallest.
- A 20 % flash wait-state penalty changes totals by at most 0.4 mJ.

**Savings relative to (a)**

| System | Energy saving | With ε = 0.2 | p_Holm |
|---|---|---|---|
| (b) | 49 to 56 % | 50 to 57 % | ≤ 7·10⁻⁶ |
| (c) | 21 to 38 % | 22 to 40 % | ≤ 5·10⁻⁶ |

## 3. Experiment B: Stock `QUEUEBUF_CONF_NUM = 8`

| System | Buffers | CSMA HSR | TSCH HSR |
|---|---|---:|---:|
| (a) ML-KEM + ML-DSA | stock (8) | 0 % (0/5) | 0 % (0/5) |
| (b) KEM-Auth | stock (8) | 0 % (0/5) | 0 % (0/5) |
| (c) KEM-Auth + PQ-Frag | stock (8) | 100 % (5/5) | 100 % (5/5) |
| (d) Full adaptive | stock (8) | 100 % (5/5) | 100 % (5/5) |

- With stock Contiki-NG buffers, standard 6LoWPAN with 1200-byte datagrams cannot send a
  single PQC handshake message, even at 1 hop on a lossless channel.
- A 1200-byte datagram needs 12–13 fragments, but sicslowpan requires fragments + 1 free
  queue buffers and only 8 exist, so the datagram is dropped at the sender.
- PQ-Frag sends k ≤ 4-frame blocks and checks `queuebuf_numfree()` before each block.
- **Correction (Section 8.4):** this is a property of the datagram size, not of standard
  6LoWPAN. With buffer-aware 448-byte datagrams (6 fragments), (a) and (b) complete 5/5
  1-hop handshakes with stock buffers. They remain much slower than PQ-Frag under loss.

## 4. Experiment C: Downgrade Attacks and Adaptive Transition

### 4.1 Active downgrade attack (Fig. 5, right)

**Adversary**
- The forwarder adjacent to the initiator acts as an on-path attacker (`src/node/pqcw-attack.c`).

**Attack modes**

| Mode | What the adversary does |
|---|---|
| `atk_reject` | Answers every KA_INIT with a forged `REJECT(below floor, min_level = 512)` |
| `atk_tamper` | Rewrites the level offer of the first KA_INIT in flight (suite byte & 0x3F, UDP checksum fixed) |
| `atk_both` | Both of the above |

**Setup**
- System (d), 3 hops, CSMA and TSCH, 20 seeds each.
- The initiator restarts the handshake up to 2 times if M2 never arrives.

**Results**

| Scenario | MAC | Runs | Established | Downgrades | Forged REJECT injected / ignored | Tampered M1 | Restarts | Median latency (ms) |
|---|---|---:|---:|---:|---|---:|---:|---:|
| atk_reject | CSMA | 20 | 20 | 0 | 20 / 20 | 0 | 0 | 5826 |
| atk_reject | TSCH | 20 | 20 | 0 | 20 / 20 | 0 | 0 | 16470 |
| atk_tamper | CSMA | 20 | 20 | 0 | 0 / 0 | 20 | 20 | 28100 |
| atk_tamper | TSCH | 20 | 20 | 0 | 0 / 0 | 20 | 20 | 139300 |
| atk_both | CSMA | 20 | 20 | 0 | 40 / 40 | 20 | 20 | 27650 |
| atk_both | TSCH | 20 | 20 | 0 | 40 / 40 | 20 | 20 | 146000 |

**Downgrade success: 0 / 120 runs** (95 % Wilson upper bound 16.1 % per 20-run cell, and
3.1 % over all 120 runs).

**How each attack is defeated**
- *Forged REJECT:* every unauthenticated reject proposing a lower level is ignored, as
  enforced in code (rejects may only raise the level).
- *Suite tampering:*
  - The tampered offer is bound into the transcript and the policy digest.
  - The responder therefore cannot complete the handshake (1 `PQCW_ERR` per run).
  - The initiator restarts, and the clean second attempt establishes the session at the
    original ML-KEM-1024.
  - The attack only costs time: one restart period plus the repeated handshake.
- In all 120 runs, both parties agree on level 1024, the initiator's own proposal.

### 4.2 Adaptive transition vs. fixed ML-KEM-1024 (Fig. 5, left and centre)

**Scenario**
- 15 consecutive re-keys, 45 s apart, 3-hop CSMA chain, 20 seeds.
- The controller's energy input follows a time-compressed battery trace:
  E_rem = 3000 J − 150 J × i.
- Per-link PRR is lowered from 1.0 to 0.95 at re-key 5 and to 0.90 at re-key 10.
- The reference fixes the level at ML-KEM-1024 (`fix 2`) on the same seeds.

The battery trace is compressed so that the controller's 1-year lifetime budget crosses its
level thresholds within one simulation. With a full 2 × AA battery the controller always
selects ML-KEM-1024. The compression is an input scenario, not a measured discharge.

| Scenario | Handshakes | HSR | ML-KEM-1024 / 768 / 512 share | Mean energy per handshake (mJ) | Energy per 15-re-key run (mJ) | Median latency (ms) |
|---|---:|---:|---|---:|---:|---:|
| Adaptive | 300 | 100 % | 64.3 / 22.0 / 13.7 % | 29.79 | 446.8 | 5045 |
| Fixed 1024 | 300 | 100 % | 100 / 0 / 0 % | 33.00 | 495.0 | 5390 |

**Controller trajectory**
- Re-keys 0–7: ML-KEM-1024 in all seeds.
- Re-keys 9–10: switches to 768.
- Re-keys 13–14: switches to 512.
- It never goes below the 512 floor.

**Paired Wilcoxon tests** (n = 300 pairs, p_Holm ≤ 1.4·10⁻⁸)

| Metric | Whole trace | Re-keys where the controller lowered the level (n = 107) |
|---|---|---|
| Energy per handshake | −9.7 % | −25.4 % |
| Bytes | −8.6 % | −24.3 % |
| CRYPTO cycles | −10.7 % | −30.1 % |
| Latency | −7.3 % | −19.1 % |

**Lifetime implication** (for a battery spent on handshakes, E_fixed / E_adaptive − 1)
- Whole trace: +10.8 %. This figure depends on the trace, because the first 8 re-keys run at
  1024 by construction.
- Low-budget regime: +34.1 %.

## 5. Phase 1 Success Criteria

Criterion 1 is evaluated (Phase 4.5) against the correctly configured baseline (a) with
MTU-safe 1152-byte datagrams and 24 queue buffers (Section 8.3, n = 20 per cell). The
Phase 4 evaluation against the misconfigured baseline is kept in brackets for traceability.

| # | Criterion | Measured | Met |
|---|---|---|---|
| 1 | Handshake success at 5 hops, PRR 0.85, improved by ≥ 20 pp | (a) and (c) both 100 % (20/20), CSMA and TSCH: 0 pp. With stock buffers and buffer-aware datagrams, (b) reaches 80 % (4/5) on CSMA vs 100 % for (c). [Phase 4: +100 pp, invalid] | **No** |
| 1 | p95 latency at 5 hops, PRR 0.85, reduced by ≥ 30 % | (c) vs (a): −45.7 % (CSMA), −64.7 % (TSCH); p_Holm = 3·10⁻⁶, Cliff's δ = −1.0 | **Yes** |
| 1 | Energy at 5 hops, PRR 0.85, reduced by ≥ 30 % | (c) vs (a), mean: −46.0 % (CSMA), −39.6 % (TSCH); p_Holm = 3·10⁻⁶, Cliff's δ = −1.0 | **Yes** |
| 1 | Analytic model error reported | Analytic frame model within 1–3 frames (≤ 7 %) of measurement; P4 model −28 to −46 % | **Yes** |
| 2 | ≥ 40 % fewer bytes on air than ML-KEM + ML-DSA-44 | KEM-Auth (b): −48.2 to −51.4 % in all 8 cells | **Yes** |
| 2 | ≥ 30 % less energy per authenticated handshake | KEM-Auth (b): −49.4 to −56.1 % (ε = 0.2: −49.6 to −57.2 %) | **Yes** |
| 2 | All security lemmas proven | 19/19 Tamarin lemmas verified (Phase 3) | **Yes** |
| 3 | ≥ 15 % longer lifetime than fixed Level 3 | +34.1 % in the low-budget regime; +10.8 % over the whole compressed trace | **Partially** |
| 3 | Zero successful downgrades below the floor in all attack runs | 0/120 | **Yes** |

**Summary (Phase 4.5):** 7 of 9 criteria are fully met, 1 partially, and 1 is not met
(5-hop HSR gain). The latency and energy gains at 5 hops combine both contributions:
KEM-Auth removes the signature bytes and PQ-Frag repairs losses selectively. PQ-Frag alone
((c) vs (b), Section 8.3) is significant for TSCH latency (−30 % median at PRR 0.85) and
for stock buffers (−59 to −87 %), but not for CSMA latency or energy with 24 buffers.

For information, the combined stack (c) gives 36.9–41.9 % fewer bytes and 21–38 % less
energy than (a). This is below the #2 thresholds, which were defined for KEM-Auth (b).

## 6. Findings and Limitations

### 6.1 Findings

1. **Standard 6LoWPAN works for PQC at 5 hops only if the datagram size respects the RPL
   header budget and the buffer budget (corrected in Phase 4.5, Section 8).**
   - 1200-byte datagrams exceed the 1280-byte MTU at ≥ 5 hops once the 40-byte SRH is
     added, and need more fragments than the 8 stock queue buffers allow.
   - With 1152-byte datagrams and 24 buffers, (a) and (b) complete 100 % at 5 hops.
   - With 448-byte datagrams and stock buffers they complete, but 5-hop handshakes at
     PRR 0.85 take 38–256 s (median) vs 7.8–43 s for PQ-Frag.
   - PQ-Frag needs no such tuning: its k-frame blocks fit any hop count up to the MTU
     limit and the stock buffers.
2. **Removing signatures is the largest single saving.**
   - KEM-Auth halves bytes, frames and energy relative to ML-KEM + ML-DSA-44.
   - It cuts median latency by 36–53 %.
3. **PQ-Frag trades overhead for latency under loss and buffer independence.**
   - On short, lossless paths (b) is cheaper: (c) costs 15–30 % more bytes and 33–66 % more
     energy at 1–3 hops.
   - Its benefit grows with loss and depth: at 3 hops it is the fastest system on TSCH at
     every PRR and on CSMA from PRR 0.75 down (Section 9). With stock buffers its median
     5-hop latency is 59–87 % lower than that of correctly sized RAW datagrams.
   - Choosing between RAW and PQ-Frag by hop count and loss is a natural extension of the
     controller.
4. **CRYPTO energy is secondary.**
   - Calibrated pqm4 cycles contribute 0.7–15 % (KEM-Auth) and 3.7–28 % (ML-DSA baseline)
     of the handshake energy.
   - The 0–20 % wait-state band does not change any conclusion.
5. **Downgrade protection holds in the running system, not only in the Tamarin model.**
   - Forged REJECTs and in-flight suite tampering never lowered the established level.
   - Tampering costs latency (one restart).

6. **Network-wide re-keying must be scheduled (Phase 4.5, Section 10).**
   - Spread over 5 min, 19 sensors re-key with 80–96 % success while the background traffic
     keeps 83–97 % PDR; KEM-Auth + PQ-Frag needs 68 % less energy per sensor than (a).
   - A near-simultaneous storm makes RPL discard congested parents. The deep subtree loses
     its route and 58–80 % of the background traffic is lost for every system; on TSCH the
     network does not recover within 5 min. Smaller handshakes delay the collapse, but
     they do not prevent it.
7. **KEM-Auth fits the smallest target MCU (Phase 4.5, Section 11).**
   - With portable code, the signature baseline needs 95 % of a CC2652R's 80 KB RAM
     (51 KB of it ML-DSA signing stack); KEM-Auth needs 44 %, with 4.3 KB of protocol code.

### 6.2 Limitations

| # | Limitation |
|---|---|
| L1 | Native Cooja motes do not model CPU time. Crypto latency and energy come from pqm4 cycle counts at 64 MHz; their effect is small (finding 4). |
| L2 | HSR outcomes are deterministic per configuration in the chain topology, so confidence intervals reflect n = 20 rather than run-to-run variance. Phase 4.5 adds a 20-node mesh with concurrent traffic (Section 10); real-radio interference remains future work. |
| L3 | The adaptive scenario uses a time-compressed battery trace and a scripted PRR ramp. Absolute lifetime numbers apply to handshake energy only, not to application traffic. |
| L4 | In Experiment A, (d) runs at ML-KEM-1024, so its costs versus (c) at ML-KEM-512 reflect the security level, not controller overhead. |
| L5 | Frame and byte counters count each distinct link-layer frame once. MAC retransmissions appear in Energest TX time (radio energy), not in the frame counts. |
| L6 | The mesh uses one fixed 20-node layout and the unit-disk graph model with a uniform 0.90 reception ratio; mesh differences between systems are not significant after the Holm correction with 10 runs per cell, except per-sensor energy in the staggered scenario. The TSCH recovery mechanism was instrumented in one run. |
| L7 | The Cortex-M4 footprint covers the PQC handshake, transport and controller, not Contiki-NG, the radio driver or interrupt stacks; the m4fstack figures combine our static analysis with stack and code sizes published by pqm4. |

## 7. Reproduction and Artefacts

```bash
.venv/bin/python scripts/run_experiments.py build               # 12 firmware variants
.venv/bin/python scripts/run_experiments.py run A --seeds 1-20  # B: --seeds 1-5, C: 1-20
.venv/bin/python scripts/run_experiments.py parse A             # also B, C
.venv/bin/python scripts/analyze_results.py

# Phase 4.5
.venv/bin/python scripts/run_experiments.py build --fwset D      # also D2, F, Fdiag
.venv/bin/python scripts/run_experiments.py run Ddiag --seeds 1-2
.venv/bin/python scripts/run_experiments.py run D --seeds 1-20   # q32/q64 use seeds 1-5
.venv/bin/python scripts/run_experiments.py run D2 --seeds 1-5
.venv/bin/python scripts/run_experiments.py run E --seeds 1-10
.venv/bin/python scripts/run_experiments.py run Areg --seeds 1-3
.venv/bin/python scripts/run_experiments.py run F --seeds 1-10 --workers 8
.venv/bin/python scripts/run_experiments.py run Fdiag --seeds 1
.venv/bin/python scripts/run_experiments.py parse D              # also D2, E, Areg
.venv/bin/python scripts/analyze_phase45.py                       # D, E, F, Fig. 6-8
.venv/bin/python scripts/diag_mesh.py                             # F_diag.csv
.venv/bin/python scripts/m4_footprint.py                          # needs arm-none-eabi-gcc
```

Phase 4.5 firmware is written to `build/fw` by default; `PQCW_FW_DIR` selects another
directory (the regression runs used a separate `build/fw_v45`).

- **Runtime:** one 1-seed pilot of Experiment A (48 runs) took 190 s with 5 parallel Cooja
  JVMs, using at most 2.0 GB of RAM. The full matrix (A + B + C) took about 85 min with 6 workers.
  Phase 4.5: E took 41 min; a 20-mote mesh run takes 3–34 min on CSMA and
  29–49 min on TSCH, and the 30 TSCH mesh runs took 2.7 h with 8 workers.
- **Memory isolation:** every JVM runs in a `systemd-run --user --scope` with
  `MemoryMax=1200M`. When no systemd user bus is reachable (Phase 4.5 host: WSLg hides
  it), the runner instead limits each JVM's address space (`RLIMIT_AS` = 4 GiB) and a
  watchdog kills the largest Cooja JVM if `MemAvailable` drops below 900 MB; it never
  triggered.

| Artefact | Content |
|---|---|
| `experiments/results/{A,B,C}_handshakes.csv`, `*_runs.csv` | One row per handshake / run (raw parsed data) |
| `experiments/results/summary_cells.csv` | Per-cell descriptive statistics and CIs |
| `experiments/results/summary_stats.csv` | 142 tests: p, p_Holm, effect sizes |
| `experiments/results/summary_attack.csv`, `summary_adaptive.csv`, `summary_stock_queuebuf.csv` | Experiments B and C |
| `experiments/results/summary_criteria.csv` | Phase 4 criteria evaluation (superseded by Section 5) |
| `experiments/results/tables.md` | Full Markdown tables |
| `figures/fig1_hsr_vs_hops` … `fig5_adaptive_and_downgrade` (`.png` at 300 dpi, `.pdf`) | Figures 1–5 |
| `experiments/results/D_diag.csv`, `D_srh_budget.csv` | 5-hop diagnosis counters, SRH budget per hop count (Section 8.2) |
| `experiments/results/{D,D2}_handshakes.csv`, `*_runs.csv`, `summary_D.csv`, `summary_D_vs_pqfrag.csv` | Buffer sensitivity, MTU-safe and stock-buffer baselines (Sections 8.3–8.4) |
| `experiments/results/Areg_*.csv`, `summary_regression.csv` | Firmware regression against Phase 4 (Section 8.5) |
| `experiments/results/E_*.csv`, `summary_E.csv` | Loss sweep (Section 9) |
| `experiments/results/F_runs.csv`, `F_nodes.csv`, `summary_F.csv`, `summary_F_tests.csv`, `F_diag.csv` | Mesh runs, per-node outcomes, statistics, diagnosis counters (Section 10) |
| `experiments/results/m4_components.csv`, `m4_systems.csv`, `m4_fit.csv`, `m4_stack_validation.csv` | Cortex-M4 footprint (Section 11) |
| `figures/fig6_loss_sweep`, `fig7_mesh_20node`, `fig8_cortex_m4_footprint` | Figures 6–8 |

All figures use a validated colour-blind-safe palette with redundant hatching or markers.

## 8. Root Cause Analysis of the 5-Hop Collapse (Experiment D)

### 8.1 Method

- **Diagnosis build** (`PQCW_DIAG=1`): uIP statistics (`UIP_CONF_STATISTICS`) printed per
  node in `PQCW_DIAG` lines; RPL and 6LoWPAN logs at INFO level (source routing header
  construction, fragmentation, reassembly, queue-buffer checks); the Cooja script logs every
  mote line (`gen_csc.py --log-all`).
- **Runs:** (a) and (b) × CSMA/TSCH × seeds 1–2, 5 hops, lossless channel (8 runs).
- **Analysis:** the 13,808 log lines were summarised by a read-only `agy` pass and
  independently parsed by `scripts/analyze_phase45.py` (`D_diag.csv`); both agree.

### 8.2 Mechanism

Drop events summed over all six nodes, seed 1 (seed 2 is identical):

| System | MAC | SRH insertion failures | Missing datagrams at initiator | Missing bytes | Queue-buffer drops | Reassembly drops | Root `ip_drop` | Free queue buffers at root |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| (a) | CSMA | 18 | 18 | 21,600 | 0 | 0 | 0 | 24 / 24 |
| (a) | TSCH | 16 | 16 | 19,200 | 0 | 0 | 0 | 24 / 24 |
| (b) | CSMA | 9 | 9 | 10,800 | 0 | 0 | 0 | 24 / 24 |
| (b) | TSCH | 9 | 9 | 10,800 | 0 | 0 | 0 | 24 / 24 |

- Every lost datagram is a full 1200-byte downward datagram from the root: missing bytes
  = SRH failures × 1200 in all eight runs.
- RPL-Lite logs `SRH path len: 4, ComprI 9, ComprE 9, ext len 40` for the 5-hop initiator,
  followed by `packet too long: impossible to add source routing header (40 bytes)`.
- No queue-buffer, reassembly or MAC drop occurs. The drop happens in the extension-header
  insertion after UDP has counted the datagram as sent, so uIP's `ip_drop` stays 0.
- Upward datagrams carry only the 8-byte RPL hop-by-hop option (1256 B ≤ 1280 B), so M1
  arrives; the responder's M2 is lost, and the whole-message RAW retransmissions hit the
  same limit until the deadline. The outcome is deterministic: 0/20 in every 5-hop cell.

**SRH budget.** RPL-Lite inserts 8 + (h − 1) · (16 − CmprI) bytes, padded to 8, towards a
node h hops away (`D_srh_budget.csv`; CmprI = 9 for Cooja addresses, ≥ 8 for any /64):

| Hops | 1 | 2 | 3 | 4 | 5 | 6 | 8 | 10 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SRH (B), CmprI = 8 | 8 | 16 | 24 | 32 | 40 | 48 | 64 | 80 |
| Largest UDP payload (B) | 1224 | 1216 | 1208 | 1200 | 1192 | 1184 | 1168 | 1152 |

The Phase 4 RAW size of 1200 B therefore fits up to 4 hops. 1152 B fits up to 10 hops.

### 8.3 Buffer sensitivity and MTU-safe datagrams

5 hops, standard 6LoWPAN RAW transport, HSR (successful / runs) and latency of successful
handshakes:

| Variant | Queue buffers | PRR | MAC | (a) HSR | (b) HSR | (a) median / p95 (s) | (b) median / p95 (s) |
|---|---|---|---|---:|---:|---:|---:|
| 1200 B (Phase 4) | 32 | 1.00 | CSMA, TSCH | 0/5 | 0/5 | – | – |
| 1200 B (Phase 4) | 64 | 1.00 | CSMA, TSCH | 0/5 | 0/5 | – | – |
| 1152 B | 24 | 1.00 | CSMA | 20/20 | 20/20 | 10.9 / 16.1 | 6.8 / 7.2 |
| 1152 B | 24 | 0.85 | CSMA | 20/20 | 20/20 | 15.0 / 18.2 | 8.8 / 10.3 |
| 1152 B | 24 | 1.00 | TSCH | 20/20 | 20/20 | 36.0 / 36.4 | 24.4 / 24.7 |
| 1152 B | 24 | 0.85 | TSCH | 20/20 | 20/20 | 97.7 / 151.0 | 61.9 / 68.1 |

- Raising `QUEUEBUF_CONF_NUM` (with matching fragment buffers) to 32 or 64 changes nothing:
  buffers were never the bottleneck (8.2).
- Reducing the datagram to 1152 B alone restores 100 % HSR in all eight cells.

**PQ-Frag (c) against the correctly configured baselines** (5 hops, n = 20 vs 20, Mann-
Whitney U, Holm over the 48 comparisons in `summary_D_vs_pqfrag.csv`):

| MAC | PRR | vs | Median latency | p95 latency | Mean energy | p_Holm (lat. / energy) |
|---|---|---|---:|---:|---:|---|
| CSMA | 1.00 | (a) | −34.8 % | −52.6 % | −42.9 % | ≤ 5·10⁻⁶ / ≤ 5·10⁻⁶ |
| CSMA | 0.85 | (a) | −47.9 % | −45.7 % | −46.0 % | ≤ 5·10⁻⁶ / ≤ 5·10⁻⁶ |
| TSCH | 1.00 | (a) | −58.0 % | −56.9 % | −16.1 % | ≤ 5·10⁻⁶ / ≤ 5·10⁻⁶ |
| TSCH | 0.85 | (a) | −55.9 % | −64.7 % | −39.6 % | ≤ 5·10⁻⁶ / ≤ 5·10⁻⁶ |
| CSMA | 1.00 | (b) | +5.0 % | +6.2 % | −4.7 % | 1.0 / 0.043 |
| CSMA | 0.85 | (b) | −10.8 % | −4.2 % | −2.6 % | 0.40 / 1.0 |
| TSCH | 1.00 | (b) | −38.0 % | −36.6 % | +63.3 % | ≤ 5·10⁻⁶ / ≤ 5·10⁻⁶ |
| TSCH | 0.85 | (b) | −30.4 % | −21.6 % | +2.1 % | 5·10⁻⁶ / 1.0 |

- Against (a), the combined stack keeps large, significant latency and energy gains at
  5 hops (Cliff's δ = −1.0 in every row).
- Against (b), PQ-Frag alone helps TSCH latency (−30 to −38 %) but not CSMA latency or
  energy; on lossless TSCH its extra frames cost 63 % more energy.

### 8.4 Stock buffers with buffer-aware datagrams

448-byte RAW datagrams need 6 fragments, so sicslowpan's check (fragments + 1 free buffers)
and the sender's pacing check pass with the stock `QUEUEBUF_CONF_NUM = 8` (n = 5):

| Hops | PRR | MAC | (a) HSR | (b) HSR | (a) median / p95 (s) | (b) median / p95 (s) | (c) median / p95 (s) |
|---|---|---|---:|---:|---:|---:|---:|
| 1 | 1.00 | CSMA | 5/5 | 5/5 | 2.3 / 2.4 | 1.1 / 1.2 | 1.3 / 1.5 |
| 1 | 1.00 | TSCH | 5/5 | 5/5 | 15.1 / 16.4 | 7.3 / 9.9 | 8.1 / 8.5 |
| 5 | 0.85 | CSMA | 5/5 | 4/5 | 38.4 / 72.1 | 61.1 / 79.8 | 7.8 / 9.9 |
| 5 | 0.85 | TSCH | 5/5 | 5/5 | 256.4 / 402.8 | 106.2 / 280.2 | 43.1 / 53.3 |

- Experiment B's 0 % is a datagram-size effect: correctly sized datagrams work with stock
  buffers.
- Under loss at 5 hops, however, many small datagrams with whole-datagram retransmission
  are slow: PQ-Frag's median latency is 59–87 % lower (p_Holm ≤ 0.004) and its energy
  23–67 % lower (significant against (a), p_Holm = 0.001, not against (b)).

### 8.5 Firmware regression and reproducibility

- The Phase 4.5 firmware (multi-session responder, background traffic, storm trigger) was
  re-run on 48 Experiment A cells (4 systems × 2 MACs × 1 and 3 hops × PRR 0.85 × seeds
  1–3): success, latency and frame counts are identical to Phase 4 in 48/48 runs
  (`summary_regression.csv`).
- The PRR 0.85 column of Experiment E (seeds 1–10) reproduces the corresponding
  Experiment A runs bit-exactly (80/80).

## 9. Channel Loss Sweep (Experiment E)

3 hops (the deepest chain at which all four Phase 4 systems are correctly configured), per-
link PRR 1.00, 0.95, 0.90, 0.85, 0.75 and 0.70, 4 systems × 2 MACs × 10 seeds = 480 runs
(Fig. 6, `summary_E.csv`). Latency in seconds over successful handshakes; energy is the
mean network energy per successful handshake.

**CSMA, 3 hops** (n = 10 per cell)

| PRR | HSR (a) | HSR (b) | HSR (c) | HSR (d) | Median lat. (a) | (b) | (c) | (d) | p95 lat. (a) | (b) | (c) | (d) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1.00 | 100 | 100 | 100 | 100 | 5.2 | 2.8 | 3.3 | 4.6 | 7.9 | 3.2 | 3.5 | 6.1 |
| 0.95 | 100 | 100 | 100 | 100 | 5.5 | 3.2 | 3.4 | 6.0 | 5.8 | 3.3 | 3.6 | 6.8 |
| 0.90 | 100 | 100 | 100 | 100 | 6.4 | 3.6 | 3.9 | 6.6 | 8.4 | 3.9 | 4.6 | 7.8 |
| 0.85 | 100 | 100 | 100 | 100 | 7.2 | 4.1 | 4.5 | 6.7 | 9.8 | 5.6 | 5.0 | 8.8 |
| 0.75 | 100 | 90 | 100 | 100 | 12.5 | 7.5 | 5.3 | 7.6 | 12.7 | 8.0 | 6.1 | 10.0 |
| 0.70 | 70 | 90 | 80 | 80 | 14.3 | 8.6 | 6.0 | 10.6 | 15.6 | 9.3 | 6.8 | 12.6 |

| PRR | Energy (a) mJ | (b) | (c) | (d) | NACKs (c) | NACKs (d) |
|---|---:|---:|---:|---:|---:|---:|
| 1.00 | 28.0 | 13.1 | 21.7 | 30.6 | 0.40 | 1.00 |
| 0.95 | 28.4 | 14.2 | 23.5 | 33.9 | 0.30 | 0.90 |
| 0.90 | 33.6 | 15.6 | 26.1 | 37.3 | 0.80 | 1.10 |
| 0.85 | 38.6 | 20.5 | 28.1 | 39.1 | 0.50 | 1.10 |
| 0.75 | 63.1 | 38.9 | 34.3 | 50.4 | 0.40 | 0.80 |
| 0.70 | 75.8 | 44.2 | 38.2 | 56.4 | 0.62 | 0.88 |

**TSCH, 3 hops** (n = 10 per cell)

| PRR | HSR (a) | HSR (b) | HSR (c) | HSR (d) | Median lat. (a) | (b) | (c) | (d) | p95 lat. (a) | (b) | (c) | (d) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1.00 | 100 | 100 | 100 | 100 | 24.0 | 15.3 | 9.5 | 13.1 | 24.5 | 15.6 | 9.8 | 13.4 |
| 0.95 | 100 | 100 | 100 | 100 | 28.7 | 18.9 | 13.5 | 18.4 | 31.8 | 19.7 | 15.2 | 23.8 |
| 0.90 | 100 | 100 | 100 | 100 | 35.7 | 22.1 | 16.9 | 23.4 | 39.6 | 24.0 | 24.7 | 29.5 |
| 0.85 | 100 | 100 | 100 | 100 | 48.1 | 27.8 | 21.8 | 32.2 | 66.9 | 45.7 | 34.9 | 50.1 |
| 0.75 | 90 | 100 | 80 | 100 | 118.7 | 72.3 | 44.9 | 78.3 | 145.0 | 87.9 | 62.2 | 100.0 |
| 0.70 | 70 | 50 | 80 | 40 | 149.2 | 103.4 | 73.6 | 103.5 | 347.6 | 111.7 | 196.4 | 135.8 |

| PRR | Energy (a) mJ | (b) | (c) | (d) | NACKs (c) | NACKs (d) |
|---|---:|---:|---:|---:|---:|---:|
| 1.00 | 16.8 | 8.4 | 13.2 | 17.1 | 0.00 | 0.00 |
| 0.95 | 18.1 | 9.1 | 14.2 | 19.1 | 0.10 | 0.20 |
| 0.90 | 19.8 | 9.9 | 15.2 | 20.9 | 0.20 | 0.20 |
| 0.85 | 22.4 | 11.6 | 16.9 | 23.4 | 0.40 | 0.80 |
| 0.75 | 37.5 | 20.5 | 21.3 | 31.0 | 1.00 | 1.30 |
| 0.70 | 41.2 | 25.0 | 25.0 | 38.4 | 1.00 | 2.25 |

**Breaking point**
- All four systems complete 100 % of the handshakes down to PRR 0.85 on both MACs.
- The first failures appear at PRR 0.75 ((b) on CSMA; (a) and (c) on TSCH).
- At PRR 0.70, HSR falls to 70–90 % on CSMA and 40–80 % on TSCH.
- No HSR difference between systems at PRR ≤ 0.75 is significant (Fisher exact, all pairs
  p ≥ 0.17, n = 10).
- Every failure is a transport give-up on M1 (`FAIL_TX` after 8 rounds) or the 900 s TSCH
  deadline; the responder never received a complete M1. No cryptographic failure occurred.

**Latency and energy beyond the knee**
- TSCH median latency rises 2.1–2.6× between PRR 0.85 and 0.75 for every system.
- PQ-Frag (c) is the fastest system on TSCH at every PRR, and on CSMA from PRR 0.75 down
  (6.0 s vs 8.6 s for (b) and 14.3 s for (a) at PRR 0.70).
- On CSMA, (c) becomes the most energy-efficient system at PRR ≤ 0.75 (34.3 vs 38.9 mJ for
  (b) at 0.75); on TSCH it matches (b) at 0.70.
- Selective repair stays cheap: (c) needs at most 1.0 NACK per handshake on average.

## 10. 20-Node RPL Mesh with Background Traffic and Re-Keying Storm (Experiment F)

### 10.1 Setup

- **Topology:** fixed 20-mote layout (190 × 120 m, UDGM range 50 m, per-link reception
  ratio 0.90): one RPL root (non-storing mode) and 19 sensors at BFS depths 1–5
  (4 / 4 / 3 / 5 / 3 nodes). The graph is 2-connected, but all 11 nodes at depth ≥ 3 reach
  the root through the depth-1 nodes 2 and 18.
- **Background traffic:** every sensor sends a 32-byte UDP datagram to the root every
  15 s (random phase). PDR is measured per phase from `PQCW_DTX` / `PQCW_DRX` logs.
- **Timeline:** all 19 sensors join (READY) → warm-up (CSMA 180 s, TSCH 300 s, no
  handshakes) → re-keying phase: every sensor starts a handshake with the root at a
  uniform random offset within the window → phase ends when all sensors are done or after
  window + deadline + 300 s → cool-down (180 / 300 s).
- **Scenarios:** `storm` (window 30 s on CSMA, 120 s on TSCH: near-simultaneous re-keying
  of the whole network) and `stagger` (window 300 s, CSMA only).
- **Responder:** the root serves up to 8 concurrent sessions (per-peer state, freed 10 s
  (CSMA) / 60 s (TSCH) after completion) and rate-limits re-INITs (32 per minute). A sensor
  whose handshake fails at the transport level restarts it up to 3 times after a random
  back-off.
- **Systems:** (a) baseline with MTU-safe 1152-byte RAW datagrams (Section 8), (c) and (d).
  10 seeds per cell; 60 CSMA and 30 TSCH runs.
- **Metrics:** HSR over all 190 sensor handshakes per cell (Wilson CI; per-run HSR is used
  for the tests), handshake latency of successful handshakes, background PDR per phase
  (bootstrap CI over runs), per-sensor energy during the re-keying phase minus the
  warm-up baseline rate (background traffic and idle listening removed), root energy.
  Tests: Mann-Whitney U on per-run values, Holm over all mesh comparisons.

### 10.2 Results

Fig. 7; `summary_F.csv`, `F_runs.csv`, `F_nodes.csv`. All 90 runs completed and all 19
sensors joined the DODAG in every run.

**Handshakes**

| MAC | Scenario | System | Runs | HSR % [95 % CI] | Median / p95 latency (s) | Restarts / node | Responder slot-full rejects / run |
|---|---|---|---:|---|---:|---:|---:|
| CSMA | stagger | (a) | 10 | 80.0 [73.7, 85.1] | 10.5 / 61.1 | 0.6 | 0.0 |
| CSMA | stagger | (c) | 10 | 96.3 [92.6, 98.2] | 4.5 / 15.4 | 0.1 | 0.0 |
| CSMA | stagger | (d) | 10 | 89.5 [84.3, 93.1] | 6.5 / 20.0 | 0.3 | 0.0 |
| CSMA | storm | (a) | 10 | 26.8 [21.0, 33.6] | 22.9 / 65.5 | 2.0 | 2.8 |
| CSMA | storm | (c) | 10 | 37.9 [31.3, 45.0] | 7.8 / 41.7 | 1.7 | 47.8 |
| CSMA | storm | (d) | 10 | 33.7 [27.3, 40.7] | 12.2 / 71.0 | 1.9 | 53.1 |
| TSCH | storm | (a) | 10 | 21.1 [15.9, 27.4] | 267.2 / 774.3 | 0.8 | 0.0 |
| TSCH | storm | (c) | 10 | 27.4 [21.5, 34.1] | 73.8 / 671.1 | 1.2 | 23.3 |
| TSCH | storm | (d) | 10 | 20.5 [15.4, 26.8] | 76.1 / 380.8 | 1.2 | 8.0 |

**Background traffic and energy** (PDR per phase; energy per sensor during re-keying with
the warm-up rate subtracted; depth = RPL hop count at the start of re-keying)

| MAC | Scenario | System | PDR warm % | PDR storm % [95 % CI] | PDR storm, depth ≥ 3 % | PDR cool % | Energy / sensor in storm (mJ) | Root energy (mJ) | HSR by depth 1/2/3/4/5 % |
|---|---|---|---:|---|---:|---:|---:|---:|---|
| CSMA | stagger | (a) | 100.0 | 82.9 [69.0, 96.0] | 74.0 | 87.5 | 117.7 | 298.3 | 100/88/67/74/67 |
| CSMA | stagger | (c) | 100.0 | 97.0 [91.3, 99.9] | 95.4 | 100.0 | 37.4 | 102.6 | 100/98/97/96/90 |
| CSMA | stagger | (d) | 100.0 | 90.2 [76.6, 99.8] | 84.2 | 96.7 | 62.0 | 125.4 | 100/95/87/82/83 |
| CSMA | storm | (a) | 100.0 | 30.5 [27.1, 33.9] | 5.2 | 84.2 | 101.1 | 167.4 | 90/35/3/0/0 |
| CSMA | storm | (c) | 100.0 | 42.2 [34.0, 53.6] | 12.5 | 73.3 | 102.9 | 52.6 | 95/68/10/6/3 |
| CSMA | storm | (d) | 100.0 | 35.3 [31.1, 40.5] | 6.4 | 78.5 | 84.7 | 55.7 | 95/52/10/4/0 |
| TSCH | storm | (a) | 99.8 | 20.0 [16.3, 24.3] | 3.7 | 19.8 | 11.3 | 66.2 | 70/25/7/0/0 |
| TSCH | storm | (c) | 99.8 | 33.5 [26.8, 41.3] | 12.5 | 29.5 | 13.5 | 16.3 | 80/42/10/0/0 |
| TSCH | storm | (d) | 99.8 | 26.1 [20.7, 32.6] | 7.7 | 23.4 | 8.0 | 15.9 | 75/22/0/0/0 |

**Tests** (per-run values, n = 10 vs 10, Holm over all 27 mesh comparisons)

| MAC | Scenario | Comparison | Metric | Means | p (MWU) | p_Holm | Cliff's δ |
|---|---|---|---|---|---:|---:|---:|
| CSMA | stagger | (c) vs (a) | hsr | 96.3 vs 80.0 | 0.124 | 1.000 | +0.32 |
| CSMA | stagger | (c) vs (a) | pdr_storm | 97.0 vs 82.9 | 0.138 | 1.000 | +0.39 |
| CSMA | stagger | (c) vs (a) | e_per_node_net_mj | 37.4 vs 117.7 | 0.002 | 0.046 | -0.84 |
| CSMA | stagger | (d) vs (a) | hsr | 89.5 vs 80.0 | 0.564 | 1.000 | +0.14 |
| CSMA | stagger | (d) vs (a) | pdr_storm | 90.2 vs 82.9 | 0.562 | 1.000 | +0.16 |
| CSMA | stagger | (d) vs (a) | e_per_node_net_mj | 62.0 vs 117.7 | 0.026 | 0.592 | -0.60 |
| CSMA | stagger | (d) vs (c) | hsr | 89.5 vs 96.3 | 0.304 | 1.000 | -0.20 |
| CSMA | stagger | (d) vs (c) | pdr_storm | 90.2 vs 97.0 | 0.322 | 1.000 | -0.26 |
| CSMA | stagger | (d) vs (c) | e_per_node_net_mj | 62.0 vs 37.4 | 0.011 | 0.283 | +0.68 |
| CSMA | storm | (c) vs (a) | hsr | 37.9 vs 26.8 | 0.023 | 0.551 | +0.60 |
| CSMA | storm | (c) vs (a) | pdr_storm | 42.2 vs 30.5 | 0.031 | 0.687 | +0.58 |
| CSMA | storm | (c) vs (a) | e_per_node_net_mj | 102.9 vs 101.1 | 0.623 | 1.000 | +0.14 |
| CSMA | storm | (d) vs (a) | hsr | 33.7 vs 26.8 | 0.112 | 1.000 | +0.42 |
| CSMA | storm | (d) vs (a) | pdr_storm | 35.3 vs 30.5 | 0.241 | 1.000 | +0.32 |
| CSMA | storm | (d) vs (a) | e_per_node_net_mj | 84.7 vs 101.1 | 0.850 | 1.000 | -0.06 |
| CSMA | storm | (d) vs (c) | hsr | 33.7 vs 37.9 | 0.173 | 1.000 | -0.36 |
| CSMA | storm | (d) vs (c) | pdr_storm | 35.3 vs 42.2 | 0.198 | 1.000 | -0.35 |
| CSMA | storm | (d) vs (c) | e_per_node_net_mj | 84.7 vs 102.9 | 0.521 | 1.000 | -0.18 |
| TSCH | storm | (c) vs (a) | hsr | 27.4 vs 21.1 | 0.091 | 1.000 | +0.44 |
| TSCH | storm | (c) vs (a) | pdr_storm | 33.5 vs 20.0 | 0.006 | 0.151 | +0.74 |
| TSCH | storm | (c) vs (a) | e_per_node_net_mj | 13.5 vs 11.3 | 0.850 | 1.000 | +0.06 |
| TSCH | storm | (d) vs (a) | hsr | 20.5 vs 21.1 | 1.000 | 1.000 | +0.00 |
| TSCH | storm | (d) vs (a) | pdr_storm | 26.1 vs 20.0 | 0.121 | 1.000 | +0.42 |
| TSCH | storm | (d) vs (a) | e_per_node_net_mj | 8.0 vs 11.3 | 0.054 | 1.000 | -0.52 |
| TSCH | storm | (d) vs (c) | hsr | 20.5 vs 27.4 | 0.052 | 1.000 | -0.51 |
| TSCH | storm | (d) vs (c) | pdr_storm | 26.1 vs 33.5 | 0.089 | 1.000 | -0.46 |
| TSCH | storm | (d) vs (c) | e_per_node_net_mj | 8.0 vs 13.5 | 0.121 | 1.000 | -0.42 |

**Findings**

- Before re-keying, the background PDR is 99.2–100 % in every run.
- **Staggered re-keying (CSMA)** is sustainable: (c) completes 96.3 % of the handshakes,
  keeps the background PDR at 97.0 % during re-keying and recovers to 100 % afterwards;
  (a) reaches 80.0 % and 82.9 %. (c) uses 68 % less energy per sensor than (a) (37.4 vs
  117.7 mJ, p_Holm = 0.046, Cliff's δ = −0.84), the only difference that survives the
  Holm correction. The HSR and PDR advantages of (c) (+16 pp, +14 pp) point the same way
  but are not significant with 10 runs, because a few runs per system collapse
  (Section 10.3) and dominate the variance.
- **A near-simultaneous storm overloads the 20-node network for every system.** HSR falls
  to 27–38 % (CSMA) and 21–27 % (TSCH), and the background PDR during re-keying to
  30–42 % (CSMA) and 20–34 % (TSCH); at depth ≥ 3 only 4–13 % of the background datagrams
  arrive. Handshakes from depth 1 still succeed (70–95 %); from depth ≥ 4 almost none do.
- In the storm, (c) ranks first on every network metric (CSMA HSR +11 pp and PDR +12 pp
  vs (a), unadjusted p = 0.02–0.03; TSCH PDR +13.5 pp, unadjusted p = 0.006), and its
  median handshake latency is 2.9–3.6× lower than that of (a). None of these differences
  is significant after the Holm correction.
- (d) does not improve on (c) in the mesh: its larger ML-KEM-1024 messages add load
  exactly when the network is congested. The controller's channel and energy inputs do
  not include network-wide load.
- The responder slot table (8 sessions) overflows in the CSMA storm for (c) and (d)
  (48–53 rejected INITs per run, recovered by the initiators' restarts); (a), whose
  handshakes progress more slowly, rarely fills it.
- The root, which terminates all 19 handshakes, spends 52.6 mJ with (c) vs 167.4 mJ with
  (a) in the CSMA storm and 16.3 vs 66.2 mJ on TSCH, because it never signs.
- After a CSMA storm the background PDR recovers to 73–84 %; after a TSCH storm it stays at
  20–30 % for the whole 300-s cool-down.

### 10.3 Why background traffic collapses: RPL parent loss

Two CSMA runs (storm/(c) and stagger/(d), seed 1; the latter is the worst stagger run of
(d)) and one TSCH run (storm/(c), seed 1) were repeated with the diagnosis firmware (RPL and
6LoWPAN INFO logs, uIP statistics, `run_experiments.py run Fdiag`); all three reproduce the original runs exactly (same
handshake outcomes and the same sent and delivered background datagrams: 1,263 / 771,
891 / 614 and 2,218 / 1,174).
`scripts/diag_mesh.py` counts events per phase (`F_diag.csv`); a read-only `agy` pass over
the extracted event log of the two CSMA runs returned identical counts. "storm" denotes
the re-keying phase in both scenarios.

| Run | Phase | Background lost / sent | … lost at source for lack of a route | MAC TX per frame | No-ACK give-ups | Link metric > ETX 4 | Parent switches | "No parent" | Local repairs | Nodes with no-route drops | TSCH enqueue failures | TSCH desync |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CSMA storm, (c) | warm | 0 / 228 | 0 | 1.19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| CSMA storm, (c) | storm | 237 / 397 | 165 | 1.58 | 120 | 299 | 1251 | 198 | 13 | 12 | 0 | 0 |
| CSMA storm, (c) | cool | 40 / 228 | 40 | 1.21 | 0 | 1 | 15 | 0 | 0 | 12 | 0 | 0 |
| CSMA stagger, (d) | warm | 0 / 228 | 0 | 1.19 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| CSMA stagger, (d) | storm | 432 / 769 | 207 | 1.77 | 187 | 295 | 2553 | 307 | 13 | 12 | 0 | 0 |
| CSMA stagger, (d) | cool | 61 / 228 | 61 | 1.18 | 0 | 2 | 10 | 0 | 0 | 10 | 0 | 0 |
| TSCH storm, (c) | warm | 1 / 380 | 0 | 1.42 | 1 | 2 | 5 | 0 | 0 | 0 | 0 | 0 |
| TSCH storm, (c) | storm | 802 / 1303 | 465 | 1.51 | 28 | 50 | 219 | 98 | 97 | 15 | 1122 | 9 |
| TSCH storm, (c) | cool | 241 / 380 | 153 | 1.82 | 0 | 3 | 34 | 16 | 16 | 9 | 574 | 0 |

- During warm-up at most one datagram is lost and routes are stable (≤ 5 parent switches).
- The handshake burst multiplies the frame rate (8× on CSMA in the storm run; fragments of 1–4 KB
  messages funnelled through the depth-1 relays). CSMA needs more transmissions per frame
  (1.19 → 1.58–1.77) and occasionally gives up, and RPL's link estimator (EWMA with a no-ACK penalty) pushes
  ≈ 300 link metrics above MRHOF's limit of 512 (ETX 4).
- MRHOF then discards those parents: 1,251–2,553 parent switches and 198–307 "no parent"
  events, 13 local repairs. The same 12 sensors lose their default route in both runs and
  drop their own packets ("No next-hop found", 853–858 drops): all 11 nodes at depth ≥ 3
  and node 11, the depth-2 relay that connects them to node 2.
- 48–70 % of the lost background datagrams never leave their source; the rest are lost
  on the way to the root (relays without a route, MAC give-ups). True MAC collisions are not reported and
  queue-buffer shortage concerns only the fragmented handshake datagrams.
- The detachment outlives the storm: 10–12 nodes still drop for lack of a route during the
  cool-down, which explains the PDR of 73–84 % after a CSMA storm.
- **TSCH** fails in the same way during the storm (15 nodes with no-route drops, 98
  "no parent", 97 local repairs; 465 of 802 lost datagrams dropped at the source) and in
  addition 9 nodes lose TSCH synchronisation ("leaving the network"). Unlike CSMA it does
  not recover: during the cool-down the relays 9 and 13 keep their whole 8-entry queue
  occupied by packets for one neighbour (node 4) and reject 574 further frames ("can't
  send packet", queue 7/8 or global 8/8), and 9 nodes still have no route. This explains
  why the TSCH background PDR stays low after the storm. Only one TSCH run was
  instrumented; the same pattern in the other TSCH runs is inferred from their PDR.
- The failure mode is therefore control-plane collapse caused by the handshake volume,
  not loss of the background packets themselves. Smaller handshakes reduce the load
  ((c) ranks first in Section 10.2) but do not prevent the collapse. A deployment should spread re-keying (stagger) and could pin parents during
  re-keying; both are outside this work.

## 11. Cortex-M4 Memory Footprint

### 11.1 Method

- `scripts/m4_footprint.py` cross-compiles `src/crypto`, `src/transport`, `src/adaptive`,
  the PQClean ML-KEM-512/768/1024 and ML-DSA-44 "clean" sources and a footprint image
  (`src/m4/`) with `arm-none-eabi-gcc` 13.2 (`-mcpu=cortex-m4 -mthumb -Os
  -ffunction-sections -fdata-sections -fstack-usage -fcallgraph-info=su`), linked with
  `--gc-sections` against newlib-nano (0 warnings).
- The image links every path a sensor node needs and one session of node state
  (`src/m4/m4_state.c`, mirroring the globals of `pqc-node.c`). A loopback harness
  (`m4_main.c`) keeps the code reachable; its own state is excluded.
- **Flash** = `.text` + `.rodata` + `.data` initialisers; **static RAM** = `.data` +
  `.bss`, attributed per input section from the linker map (the component sum matches
  `arm-none-eabi-size` within 7 B of alignment fill).
- **Peak stack** = worst-case call-graph depth from the protocol entry points
  (`pqcw_hs_start`, `pqcw_hs_input`, PQ-Frag, controller) using GCC's per-function frames.
  No recursion and no dynamic frames exist.
- Two primitive back-ends:
  - **PQClean clean** (the code used in the simulations): fully analysed statically.
  - **pqm4 m4fstack** (stack-optimised Cortex-M4 assembly, the deployment choice): each
    ML-KEM / ML-DSA API call is replaced by the stack pqm4 measured on hardware, and the
    scheme's code size by pqm4's measured `.text` (`third_party/pqm4/benchmarks.md`).
- **Validation:** for the clean primitives the static worst case lies within −0.8 % to
  +5.5 % of pqm4's hardware measurement for all 20 API functions
  (`m4_stack_validation.csv`), e.g. ML-KEM-512 decapsulation 9,872 vs 9,560 B, ML-DSA-44
  signing 51,800 vs 51,976 B.

### 11.2 Components (clean back-end, after garbage collection)

| Component | Flash (B) | Static RAM (B) |
|---|---:|---:|
| Handshake core (handshake, HKDF, DRBG, primitive wrappers, cost model) | 3,889 | 80 |
| KEM-Auth | 1,226 | 0 |
| ML-DSA baseline (SIGMA-I) | 1,306 | 0 |
| PQ-Frag transport (RAW and selective) | 1,728 | 0 |
| Policy + rate limiter | 392 | 0 |
| Adaptive controller | 996 | 0 |
| Session state, one session | 0 | 25,028 |
| FIPS 202 / SHA-2 (shared) | 13,082 | 0 |
| ML-KEM-512 / 768 / 1024 | 3,518 / 3,582 / 3,776 | 0 |
| ML-DSA-44 | 6,588 | 0 |
| libc (newlib-nano: memcpy, memset, malloc) | 2,188 | 412 |

- The protocol code of this work (KEM-Auth, PQ-Frag, controller, policy) is 4.3 KB.
- Session state is sized for the largest message (4 KB buffers for the outgoing message,
  the received message and the PQ-Frag reassembly buffer, plus maximum-size keys); it is
  identical for all systems and could be reduced for ML-KEM-512-only builds.
- The clean back-end allocates Keccak contexts of 200–208 B on the heap and frees them
  after each use; pqm4 keeps them on the stack.

### 11.3 Per system

| System | Back-end | Flash (B) | Static RAM (B) | Peak stack (B) | RAM total (B) |
|---|---|---:|---:|---:|---:|
| (a) ML-KEM + ML-DSA | clean | 32,691 | 25,520 | 52,280 | 77,800 |
| (a) ML-KEM + ML-DSA | m4fstack | 59,637 | 25,520 | 5,500 | 31,020 |
| (b), (c) KEM-Auth (+ PQ-Frag) | clean | 26,023 | 25,520 | 10,200 | 35,720 |
| (b), (c) KEM-Auth (+ PQ-Frag) | m4fstack | 35,833 | 25,520 | 2,676 | 28,196 |
| (d) Full adaptive | clean | 34,377 | 25,520 | 21,248 | 46,768 |
| (d) Full adaptive | m4fstack | 64,165 | 25,520 | 3,700 | 29,220 |

- The peak always occurs in `pqcw_hs_input`: ML-DSA-44 signing for (a), ML-KEM
  decapsulation at the highest enabled level for (b)–(d).
- (b) and (c) share one image: PQ-Frag's RAW and selective modes live in the same 1.7 KB.

### 11.4 Fit on WSN microcontrollers (share of the part's capacity, %)

| System | Back-end | nRF52840 (1 MB / 256 KB) flash / RAM | CC2652R (352 KB / 80 KB) | CC1352P7 (704 KB / 144 KB) | STM32F407 (1 MB / 192 KB) |
|---|---|---|---|---|---|
| (a) | clean | 3.1 / 29.7 | 9.1 / **95.0** | 4.5 / 52.8 | 3.1 / 39.6 |
| (a) | m4fstack | 5.7 / 11.8 | 16.5 / 37.9 | 8.3 / 21.0 | 5.7 / 15.8 |
| (b), (c) | clean | 2.5 / 13.6 | 7.2 / 43.6 | 3.6 / 24.2 | 2.5 / 18.2 |
| (b), (c) | m4fstack | 3.4 / 10.8 | 9.9 / 34.4 | 5.0 / 19.1 | 3.4 / 14.3 |
| (d) | clean | 3.3 / 17.8 | 9.5 / 57.1 | 4.8 / 31.7 | 3.3 / 23.8 |
| (d) | m4fstack | 6.1 / 11.1 | 17.8 / 35.7 | 8.9 / 19.8 | 6.1 / 14.9 |

- Every configuration fits all four parts in flash (≤ 18 %).
- With portable code, the signature baseline needs 95 % of the CC2652R's 80 KB RAM before
  the OS and network stack; it does not fit in practice. KEM-Auth needs 44 %.
- With pqm4 m4fstack, every system needs ≤ 38 % of the CC2652R's RAM; the remaining
  difference between systems is the stack (2.7 KB for KEM-Auth vs 5.5 KB for (a)).
- The figures exclude Contiki-NG, the radio driver and interrupt stacks, which add to every
  system equally.
