# Phase 4, 4.5, 4.6 and 4.7a Results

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
(`docs/ARCHITECTURE.md`), Sections 1–7, and two sets of extensions.

- **Phase 4.5, Sections 8–11:** root-cause diagnosis of the 5-hop collapse, a
  channel-loss sweep, a 20-node RPL mesh with background traffic and a re-keying storm,
  and the Cortex-M4 memory footprint.
- **Phase 4.7a, Section 14:** diagnosis of the TSCH storm results, which uncovered a
  defect in the Orchestra scheduler rule used by all TSCH runs (contiki-ng/contiki-ng
  issue #3354, fixed by PR #3355), the corrected Experiment H on TSCH, and two
  implementation findings for PQ-Frag; an ablation of the two fixes, the re-runs of the
  affected Experiment F and E TSCH results, the measured failure mechanism of Experiment G,
  and seed-bootstrap CIs for all pooled p95 latencies (Sections 14.6–14.11). Limitation
  L10 lists the earlier results the defect affects.
- **Phase 4.7a, Section 15:** Orchestra burst mode (`TSCH_CONF_BURST_MAX_LEN` 0 / 4 / 8)
  on chains (Experiment I1) and in the 20-node TSCH storm (I2), with a per-slotframe
  count of burst timeslots that overlap scheduled Orchestra cells.
- **Phase 4.6, Sections 12–13:** PQ-Frag DoS protection under an active adversary,
  congestion-aware admission control in the 20-node storm, and the refresh of Sections 2–5
  and Fig. 1–4 with the corrected 1152-byte baselines.

Phase 4 in brief:

- 1,160 Cooja simulations in total, all of which completed (0 failed or aborted runs).
- Descriptive statistics with 95 % confidence intervals.
- Hypothesis tests with Holm-Bonferroni correction and effect sizes.
- The status of the Phase 1 success criteria (`docs/RESEARCH_PROPOSALS.md`).

Phase 4.5 adds 869 Cooja simulations (D 200, D-diagnosis 8, D2 40, E 480, regression 48,
20-node mesh 90, mesh diagnosis 3), all of which completed, and a Cortex-M4 cross-compiled
footprint analysis.

Phase 4.6 adds 560 Cooja simulations (A1152 320, G 160, H 80), all of which completed. Ten
TSCH admission runs with a too-short storm phase were discarded and repeated
(Section 13.1); they are not counted.

Phase 4.7a adds 861 Cooja simulations (diagnosis 12, H47 40, worker benchmark 36, H47o
40, F47 3, E47 80, Gdiag_all 40, I1 540, I1diag 4, I2 60, I2diag 6), all of which
completed. Two validation runs of an interim fix variant (replaced by the upstream PR #3355 logic before
any result was used) were discarded and are not counted.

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

- Holm-Bonferroni correction is applied jointly over all 190 tests in `summary_stats.csv`
  (Phase 4.6: 180 Experiment A tests with the corrected (a)/(b) cells, plus 10 adaptive
  tests; Phase 4 had 142 because the misconfigured 5-hop baselines had no latency or
  energy samples).
- 143 of the 190 tests are significant at α = 0.05.
- Phase 4.5 and 4.6 experiments use their own Holm families (one per summary file).

### 1.5 Run inventory

| Experiment | Runs | Handshakes | OK runs | Failed runs |
|---|---:|---:|---:|---:|
| A: 4 systems × 3 hop counts × 2 MACs × 2 channels × 20 seeds | 960 | 960 | 960 | 0 |
| A1152 (Phase 4.6): (a), (b) with 1152-byte datagrams, 1 and 3 hops (5 hops: Exp. D) | 320 | 320 | 320 | 0 |
| B: stock buffers, 1 hop, 4 systems × 2 MACs × 5 seeds | 40 | 40 | 40 | 0 |
| C: 3 attack modes × 2 MACs × 20 seeds | 120 | 120 | 120 | 0 |
| C: adaptive and fixed-1024 re-keying, CSMA, 2 × 20 seeds | 40 | 600 | 40 | 0 |
| Total Phase 4 (A, B, C) | 1,160 | 1,720 | 1,160 | 0 |
| G (Phase 4.6): 4 guard/attack scenarios × 2 MACs × 20 seeds, 3 handshakes each | 160 | 480 | 160 | 0 |
| H (Phase 4.6): 4 systems × 2 MACs × 10 seeds, 20-node storm, 19 handshakes each | 80 | 1,520 | 80 | 0 |
| Diagnosis (Phase 4.7a): Hdiag (2 runs × 3 instrumentation versions), Gdiag 4, Hdiag47 2 | 12 | 164 | 12 | 0 |
| H47 (Phase 4.7a): Experiment H on TSCH with the Orchestra fix, 4 systems × 10 seeds | 40 | 760 | 40 | 0 |
| H47o (Phase 4.7a): as H47 with the Orchestra fix only (ablation) | 40 | 760 | 40 | 0 |
| E47 (Phase 4.7a): Experiment E on TSCH, 3 hops, RX 0.75 / 0.70, 4 systems × 10 seeds, fixed | 80 | 80 | 80 | 0 |
| F47 (Phase 4.7a): Experiment F on TSCH, fixed, seed 1 identity check | 3 | 57 | 3 | 0 |
| Gdiag_all (Phase 4.7a): Experiment G guarded attack, diagnosis replay, 20 seeds × 2 MACs | 40 | 120 | 40 | 0 |
| Worker benchmark (Phase 4.7a): 12 runs × 1, 2, 4 workers | 36 | 252 | 36 | 0 |
| I1 (Phase 4.7a): TSCH burst mode on chains, 3 systems × 3 burst lengths × 3 hop counts × 2 channels × 10 seeds | 540 | 540 | 540 | 0 |
| I1diag (Phase 4.7a): burst-mode chain diagnosis, 2 systems × 2 burst lengths | 4 | 4 | 4 | 0 |
| I2 (Phase 4.7a): TSCH burst mode in the 20-node storm, 2 systems × 3 burst lengths × 10 seeds | 60 | 1,140 | 60 | 0 |
| I2diag (Phase 4.7a): burst-mode storm diagnosis, (c), 2 burst lengths × 3 seeds | 6 | 114 | 6 | 0 |

- "Failed" means the simulator run itself failed, not the handshake.
- A run is OK when its test script terminates normally.
- A handshake deadline (`FAIL_DEADLINE`) is a measured outcome, not a failed run.

**Data hygiene**
- Pilot runs and the 40 adaptive runs affected by an end-snapshot bug (fixed in
  `scripts/gen_csc.py`) were excluded and re-run.
- The excluded raw logs are kept in the git-ignored `logs/runs_pilot/` and `logs/runs_stale/`.

## 2. Experiment A: Multi-Hop and Lossy-Channel Matrix

> **Phase 4.6 refresh.** Every number, test and figure in this section (Fig. 1–4) uses the
> correctly configured RAW baselines: (a) and (b) send MTU-safe 1152-byte datagrams
> (Section 8). Their 1- and 3-hop cells were re-run as experiment `A1152` (320 runs) and
> their 5-hop cells are the Experiment D scenario `d1152` (Section 8.3); systems (c) and (d)
> are the unchanged Phase 4 runs. The Phase 4 1200-byte runs of (a) and (b) are no longer
> used anywhere. n = 20 handshakes per cell; tests are Fisher exact (HSR) and Mann-Whitney U
> (all other metrics), Holm-Bonferroni corrected over all 190 tests of
> `summary_stats.csv`, with Cliff's δ as effect size.

### 2.1 Handshake success rate (Fig. 1)

| MAC | PRR | Hops | (a) | (b) | (c) | (d) |
|---|---|---|---:|---:|---:|---:|
| CSMA / TSCH | 1.00 and 0.85 | 1 | 100 | 100 | 100 | 100 |
| CSMA / TSCH | 1.00 and 0.85 | 3 | 100 | 100 | 100 | 100 |
| CSMA / TSCH | 1.00 and 0.85 | 5 | 100 | 100 | 100 | 100 |

- All 48 cells complete 20/20 handshakes (Wilson 95 % CI [84, 100] %). No HSR difference
  is significant (p_Holm = 1 for all 36 HSR tests).
- The Phase 4 result "0 % for (a) and (b) at 5 hops" was an artefact of 1200-byte datagrams
  exceeding the 1280-byte MTU once the root adds the 40-byte source routing header
  (Section 8.2); it is withdrawn.
- On these chain topologies, the systems therefore differ in latency, bytes and energy,
  not in reachability. HSR differences appear under heavier loss (Section 9: break point
  between PRR 0.75 and 0.70), in the 20-node mesh (Sections 10 and 13) and under active
  attack (Section 12).
- PQ-Frag's selective recovery is exercised: mean NACKs per handshake at 5 hops are
  1.00–1.75 for (c) and 1.00–2.15 for (d).

### 2.2 Latency (Fig. 2)

p95 handshake latency (ms), successful handshakes.

| MAC | PRR | Hops | (a) | (b) | (c) | (d) |
|---|---|---|---:|---:|---:|---:|
| CSMA | 1.00 | 1 | 2295 | 1190 | 1460 | 1986 |
| CSMA | 1.00 | 3 | 8352 | 3148 | 3489 | 8201 |
| CSMA | 1.00 | 5 | 16130 | 7198 | 7641 | 12780 |
| CSMA | 0.85 | 1 | 3281 | 1712 | 1988 | 2884 |
| CSMA | 0.85 | 3 | 10520 | 6441 | 4983 | 9683 |
| CSMA | 0.85 | 5 | 18160 | 10290 | 9861 | 15540 |
| TSCH | 1.00 | 1 | 12880 | 6630 | 8506 | 11450 |
| TSCH | 1.00 | 3 | 24730 | 15590 | 9654 | 13220 |
| TSCH | 1.00 | 5 | 36380 | 24700 | 15670 | 20780 |
| TSCH | 0.85 | 1 | 31230 | 16700 | 19000 | 26720 |
| TSCH | 0.85 | 3 | 57960 | 31220 | 33500 | 45440 |
| TSCH | 0.85 | 5 | 150900 | 68070 | 53340 | 79760 |

**(c) vs (a)**
- Median latency is 34.8–60.9 % lower in all 12 cells; p_Holm = 1.1·10⁻⁵ and
  Cliff's δ ≤ −0.97 in every cell.

**(b) vs (a)**
- Median latency is 32.2–53.4 % lower in all 12 cells; p_Holm ≤ 1.9·10⁻⁵.

**(c) vs (b): PQ-Frag alone**
- At 1 hop (b) is faster: (c) is 22.8–26.7 % slower in median latency (per-block pacing and
  the end-of-round exchange), significant in 3 of 4 cells.
- On TSCH from 3 hops, (c) is faster: −37.9 % (3 hops, PRR 1.0), −38.0 % (5 hops, PRR 1.0)
  and −30.5 % (5 hops, PRR 0.85), all p_Holm = 1.1·10⁻⁵; −18.3 % at 3 hops, PRR 0.85
  (p_Holm = 0.19, not significant).
- On CSMA at 3–5 hops the difference is between −10.8 % and +12.6 %; only the lossless
  3-hop cell (+12.6 %, p_Holm = 1.8·10⁻⁴) is significant.

### 2.3 Bytes, frames and the fragmentation model (Fig. 4)

**Frames for one 1-hop handshake at ML-KEM-512, lossless channel**

| Count | (a) | (b) | (c) |
|---|---:|---:|---:|
| P4 model (payload / 127 B, no headers) | 53 | 27 | 27 |
| Analytic model (`scripts/frag_calc.py`, multi-hop headers, 1152-byte datagrams) | 72 | 37 | 49 |
| Measured, CSMA | 75.6 | 39.8 | 49.8 |
| Measured, TSCH | 74.6 | 39.1 | 49.0 |

- The analytic model is within 0–4 frames (≤ 5 %) of the measurement.
- The header-free model of P4 underestimates the frame count by 30–46 %.

**Bytes on air relative to (a)** (all 12 cells; bytes: cell means, frames: cell medians)

| System | Bytes | Frames | p_Holm |
|---|---|---|---|
| (b) | −38.1 to −53.0 % | −36.1 to −47.9 % | ≤ 1.1·10⁻⁵ |
| (c) | −30.9 to −54.6 % | −20.9 to −48.1 % | ≤ 1.1·10⁻⁵ |

- The smallest savings of (b) are at 5 hops (−38.1 % CSMA and −41.5 % TSCH at PRR 1.0 and
  0.85 respectively): the 1152-byte datagrams need slightly more frames per byte than the
  Phase 4 1200-byte ones, and every RAW datagram carries the 40-byte SRH downwards.

**PQ-Frag overhead relative to (b)**
- At 1–3 hops (c) transmits 14.7–29.8 % more bytes and 24.7–33.6 % more frames than (b):
  compressed headers repeated in every block, the 6-byte PQ-Frag header and the
  end-of-round ACK/NACK datagrams.
- At 5 hops on lossy links the order reverses: (c) sends 14.4–22.4 % fewer bytes than (b)
  (CSMA PRR 0.85 and 1.0, TSCH PRR 0.85), because a lost fragment costs (b) a whole
  1152-byte datagram but (c) only one k-frame block.

### 2.4 Energy (Fig. 3)

Mean network energy per handshake (mJ), ε = 0.

| MAC | PRR | Hops | (a) | (b) | (c) | (d) |
|---|---|---|---:|---:|---:|---:|
| CSMA | 1.00 | 1 | 9.5 | 4.5 | 6.1 | 8.3 |
| CSMA | 1.00 | 3 | 28.5 | 13.1 | 21.8 | 31.4 |
| CSMA | 1.00 | 5 | 73.1 | 43.8 | 41.8 | 58.6 |
| CSMA | 0.85 | 1 | 12.0 | 5.7 | 7.6 | 10.6 |
| CSMA | 0.85 | 3 | 37.5 | 19.9 | 28.1 | 39.5 |
| CSMA | 0.85 | 5 | 103.4 | 57.4 | 55.8 | 78.2 |
| TSCH | 1.00 | 1 | 6.6 | 2.9 | 4.2 | 5.6 |
| TSCH | 1.00 | 3 | 16.7 | 8.3 | 13.2 | 17.1 |
| TSCH | 1.00 | 5 | 27.0 | 13.9 | 22.7 | 29.2 |
| TSCH | 0.85 | 1 | 8.2 | 3.7 | 5.0 | 7.0 |
| TSCH | 0.85 | 3 | 22.2 | 11.0 | 16.9 | 23.4 |
| TSCH | 0.85 | 5 | 51.2 | 30.3 | 31.0 | 42.8 |

**Radio dominates**
- CRYPTO energy per handshake (initiator + responder, ε = 0):
  - 0.45 mJ for KEM-Auth at ML-KEM-512, (b) and (c);
  - 0.75 mJ for (d) at ML-KEM-1024;
  - 1.87 mJ for (a), dominated by ML-DSA-44 signing.
- As a share of the total: 0.8–15 % for (b)/(c), 0.9–14 % for (d) and 1.8–28 % for (a).
  The largest shares occur at 1 hop on TSCH, where radio energy is smallest.
- A 20 % flash wait-state penalty changes totals by at most 0.4 mJ.

**Savings relative to (a)** (all 12 cells, cell means; p_Holm from Mann-Whitney U)

| System | Energy saving | With ε = 0.2 | p_Holm |
|---|---|---|---|
| (b) | 40.0 to 55.8 % | 40.2 to 56.9 % | ≤ 1.1·10⁻⁵ |
| (c) | 16.1 to 46.0 % | 16.9 to 46.1 % | ≤ 1.1·10⁻⁵ |

- (c) vs (b), medians: (c) needs 33.6–65.8 % more energy at 1–3 hops and on lossless
  5-hop TSCH; at 5 hops on CSMA and on lossy 5-hop TSCH the two are equal (−2.2 to −4.2 %,
  p_Holm ≥ 0.19).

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
| 1 | Analytic model error reported | Analytic frame model within 0–4 frames (≤ 5 %) of measurement; P4 model −30 to −46 % | **Yes** |
| 2 | ≥ 40 % fewer bytes on air than ML-KEM + ML-DSA-44 | KEM-Auth (b): −38.1 to −53.0 % over all 12 cells; 11 of 12 cells meet the threshold, 5-hop CSMA at PRR 1.0 does not (−38.1 %). [Phase 4: −48.2 to −51.4 % over the 8 cells where the misconfigured (a) succeeded] | **Partially** |
| 2 | ≥ 30 % less energy per authenticated handshake | KEM-Auth (b): −40.0 to −55.8 % over all 12 cells (ε = 0.2: −40.2 to −56.9 %) | **Yes** |
| 2 | All security lemmas proven | 19/19 Tamarin lemmas verified (Phase 3) | **Yes** |
| 3 | ≥ 15 % longer lifetime than fixed Level 3 | +34.1 % in the low-budget regime; +10.8 % over the whole compressed trace | **Partially** |
| 3 | Zero successful downgrades below the floor in all attack runs | 0/120 | **Yes** |

**Summary (Phase 4.6, all baselines corrected):** 6 of 9 criteria are fully met,
2 partially (bytes on air: 11 of 12 cells; lifetime: low-budget regime only), and 1 is not
met (5-hop HSR gain). The latency and energy gains at 5 hops combine both contributions:
KEM-Auth removes the signature bytes and PQ-Frag repairs losses selectively. PQ-Frag alone
((c) vs (b), Section 8.3) is significant for TSCH latency (−30 % median at PRR 0.85) and
for stock buffers (−59 to −87 %), but not for CSMA latency or energy with 24 buffers.

For information, the combined stack (c) gives 30.9–54.6 % fewer bytes and 16.1–46.0 % less
energy than (a) over all 12 cells. The #2 thresholds were defined for KEM-Auth (b).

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
     they do not prevent it. On TSCH these results were measured with the Orchestra
     defect of finding 10; the TSCH recovery and the PQ-Frag contribution on the fixed
     rule are given there.
7. **KEM-Auth fits the smallest target MCU (Phase 4.5, Section 11).**
   - With portable code, the signature baseline needs 95 % of a CC2652R's 80 KB RAM
     (51 KB of it ML-DSA signing stack); KEM-Auth needs 44 %, with 4.3 KB of protocol code.
8. **Unauthenticated fragmentation is a DoS lever; a keyless hash chain removes it
   (Phase 4.6, Section 12).**
   - One on-path adversary injecting forged NACKs and poisoned blocks stops every PQ-Frag
     handshake (HSR 0 %) and inflates honest traffic 4.6–6.1× (up to 11×).
   - The guard (session-bound hash chain, NACK merging and a 2× retransmission budget)
     restores 70 % (CSMA) and 78 % (TSCH) HSR and lets no forged block into a
     reassembled message; amplification falls to 2.5–2.9× and honest energy by 27–31 %.
   - Without attack it costs 18–22 % bytes, 17–19 % energy and 15 % median latency.
9. **Reactive admission control mitigates the storm on CSMA (Phase 4.6, Section 13) and,
   with the corrected Orchestra rule, on TSCH (Phase 4.7a, Section 14.5).**
   - On CSMA, deferring starts while the parent link, queue or route is congested raises
     background PDR during the storm from 35 % to 62 % (p_Holm = 0.014) and storm HSR from
     33.7 % to 55.8 % (borderline, not significant after the Holm correction:
     p_Holm = 0.061), eliminates
     transport-level failures and restores 96 % PDR after re-keying; the re-keying phase
     lasts 1.8× longer.
   - On TSCH, the Phase 4.6 result (no recovery for any system, HSR 19.5 % vs. 20.5 %) was
     caused by an Orchestra scheduler defect (finding 10). With the fix (Section 14.5),
     admission raises TSCH storm PDR from 37.6 % to 57.2 % (p_Holm = 0.017) and HSR from
     39.0 % to 51.1 % (not significant after the Holm correction, p_Holm = 0.30), at a 1.9×
     longer re-keying phase, i.e. qualitatively the same effect as on CSMA.
10. **The TSCH mesh results of Phases 4.5–4.6 were limited by an Orchestra defect, not by
    TSCH or the protocols (Phase 4.7a, Section 14).**
   - The Orchestra RPL non-storing rule removes the Tx cell of a former time source that is
     still a neighbour and keeps queueing frames for it (contiki-ng/contiki-ng issue
     #3354). After the parent switches of a re-keying storm these frames hold the shared
     queue buffers, DAO-ACKs are lost and nodes leave TSCH; the network does not recover.
   - With the upstream fix (PR #3355), cool-down PDR rises from 20–30 % to 65–88 % and HSR
     from 19–27 % to 31–52 % for all systems (40 runs). Chain results are not affected
     (limitation L10).
   - **Attribution of the TSCH storm recovery.** Most of the improvement over Phase 4.6
     comes from the Orchestra fix (PR #3355), not from PQ-Frag: the fix alone gives
     65–100 % of the HSR rise and 91–119 % of the cool-down PDR rise of every system,
     including (a), which does not use PQ-Frag (cool-down PDR 19.8 → 64.9 %,
     p_Holm = 0.037); the PQ-Frag `FAILED` fix adds no significant effect (all 24 tests
     p_Holm = 1.00, Section 14.6). The contribution of PQ-Frag is therefore measured on
     the fixed Orchestra rule, as (c) vs. (a) with both fixes: HSR 51.6 % vs. 31.1 %
     (p_Holm = 0.008, δ = 0.87), storm PDR 39.8 % vs. 30.2 % (p_Holm = 0.10, n.s.) and
     cool-down PDR 70.4 % vs. 64.9 % (p_Holm = 0.82, n.s.); Holm over the 9 tests of
     `phase4_7a/H_pqfrag_vs_baseline_tsch.csv` (the same comparison in the three arms).
     PQ-Frag raises the TSCH storm HSR, but the network-level recovery is due to the
     scheduler fix.
   - Two PQ-Frag implementation findings: the guard costs 18 % bytes without attack,
     94 % of it from the per-block authentication field; forged NACKs exhaust the 8-round
     budget, and this failure was not signalled on the feedback path (fixed).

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
| L8 | Experiment G uses a lossless 3-hop chain with one adversary at the middle relay. The guard is keyless: it binds fragments to the anchor carried in the first block, so it detects injection and replay but not an on-path node that drops or rewrites the anchor itself; dropping attacks are out of scope and reduce to loss. |
| L9 | Experiment H uses the single Experiment F layout and storm window, and fixed admission thresholds (not tuned per network); with 10 runs per cell only the CSMA storm and cool-down PDR and HSR vs. (a) remain significant after the Holm correction (HSR vs. (d): p = 0.002, p_Holm = 0.061). |
| L10 | **Orchestra defect (Section 14.1).** All TSCH runs of Phases 4–4.6 use the unpatched Orchestra RPL non-storing rule (contiki-ng/contiki-ng issue #3354), which strands unicast frames to a former time source after an RPL parent switch. Impact scan over the existing logs (`scripts/scan_orchestra_impact.py`, `experiments/results/phase4_7a/orchestra_impact_*.csv`; the old CSVs are unchanged): **affected** are the TSCH mesh results, i.e. Experiment F on TSCH (Section 10, TSCH bars of Fig. 7, the TSCH recovery analysis of Section 10.3) and Experiment H on TSCH (Section 13, TSCH panels of Fig. 10, the TSCH part of finding 9): every Experiment H TSCH run has parent switches after the initial parent selection (40/40, mean 232 per run), and the Experiment F diagnosis run shows 1,696 TSCH queue-full errors and 104 DAO max-rtx repairs. Section 14.5 replaces the Experiment H TSCH results and Section 14.7 the Experiment F TSCH results (the fixed F runs are byte-identical to the non-admission runs of Section 14.5). **Not affected** are the 1,184 TSCH chain runs (A, A1152, Areg, B, C, D, D2, E, G): in a linear chain each node has one possible parent, Experiment G records 0 parent switches after the initial selection in all 80 TSCH runs, and the 5-hop diagnosis runs (Ddiag) show 0 TSCH queue-full errors and 0 DAO max-rtx repairs. For the 19 TSCH handshake failures of Experiment E at RX ≤ 0.75, which the logs could not clear, the re-run with the fixed firmware (Section 14.8) gives 10 failures (10 of the 19 succeed, 1 new failure); 59 of the 80 runs at these points are unchanged. CSMA results do not use Orchestra and are not affected. |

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

# Phase 4.6
.venv/bin/python scripts/run_experiments.py run A1152 --seeds 1-20
.venv/bin/python scripts/run_experiments.py parse A1152          # Section 2 uses A1152 + D
.venv/bin/python scripts/analyze_results.py                       # Sections 2-5, Fig. 1-5
.venv/bin/python scripts/run_experiments.py build --fwset G      # also H
.venv/bin/python scripts/run_experiments.py run G --seeds 1-20 --workers 4
.venv/bin/python scripts/run_experiments.py run H --seeds 1-10 --workers 7
.venv/bin/python scripts/analyze_phase46.py                       # G, H, Fig. 9-10

# Phase 4.7a (fixed firmware: PQCW_FIX47=1; H47o adds PQCW_FIX_FAILED=0)
.venv/bin/python scripts/run_experiments.py build --fwset H47     # also H47o, E47, Gdiag
.venv/bin/python scripts/run_experiments.py run H47 --seeds 1-10 --workers 2   # also H47o
.venv/bin/python scripts/run_experiments.py run F47 --seeds 1 --workers 2
.venv/bin/python scripts/run_experiments.py run E47 --seeds 1-10 --workers 2
.venv/bin/python scripts/run_experiments.py run Gdiag_all --seeds 1-20 --workers 2
.venv/bin/python scripts/scan_orchestra_impact.py                 # L10 impact scan
.venv/bin/python scripts/analyze_phase47a.py                      # H47 (Section 14.5)
.venv/bin/python scripts/analyze_phase47a_iso.py h f e g p95 pq   # Sections 14.3, 14.6-14.9, finding 10
.venv/bin/python scripts/run_experiments.py build --fwset I1      # also I2, I1diag (PQCW_BURST 0/4/8)
.venv/bin/python scripts/run_experiments.py run I1 --seeds 1-10 --workers 2    # also I2
.venv/bin/python scripts/run_experiments.py run I1diag --seeds 1 --workers 2
.venv/bin/python scripts/analyze_phase47a_burst.py i1 i2 fig     # Section 15, Fig. 11
.venv/bin/python scripts/run_experiments.py build --fwset I2diag  # PQCW_QPROBE=1, BURST 0/8
.venv/bin/python scripts/run_experiments.py run I2diag --seeds 1-3 --workers 2
.venv/bin/python scripts/analyze_phase47a_i2ext.py lat diag      # Sections 15.4.1-15.4.2
```

Phase 4.6 firmware keeps its own names (`*_p46.cooja`, `*_mesh46.cooja`), so the Phase 4
and 4.5 firmware remains reproducible.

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
| `experiments/results/summary_stats.csv` | 190 tests: p, p_Holm, effect sizes (corrected baselines) |
| `experiments/results/summary_attack.csv`, `summary_adaptive.csv`, `summary_stock_queuebuf.csv` | Experiments B and C |
| `experiments/results/summary_criteria.csv` | Criteria evaluation against the corrected baselines (Section 5) |
| `experiments/results/tables.md` | Full Markdown tables |
| `figures/fig1_hsr_vs_hops` … `fig5_adaptive_and_downgrade` (`.png` at 300 dpi, `.pdf`) | Figures 1–5 |
| `experiments/results/D_diag.csv`, `D_srh_budget.csv` | 5-hop diagnosis counters, SRH budget per hop count (Section 8.2) |
| `experiments/results/{D,D2}_handshakes.csv`, `*_runs.csv`, `summary_D.csv`, `summary_D_vs_pqfrag.csv` | Buffer sensitivity, MTU-safe and stock-buffer baselines (Sections 8.3–8.4) |
| `experiments/results/Areg_*.csv`, `summary_regression.csv` | Firmware regression against Phase 4 (Section 8.5) |
| `experiments/results/E_*.csv`, `summary_E.csv` | Loss sweep (Section 9) |
| `experiments/results/F_runs.csv`, `F_nodes.csv`, `summary_F.csv`, `summary_F_tests.csv`, `F_diag.csv` | Mesh runs, per-node outcomes, statistics, diagnosis counters (Section 10) |
| `experiments/results/m4_components.csv`, `m4_systems.csv`, `m4_fit.csv`, `m4_stack_validation.csv` | Cortex-M4 footprint (Section 11) |
| `figures/fig6_loss_sweep`, `fig7_mesh_20node`, `fig8_cortex_m4_footprint` | Figures 6–8 |
| `experiments/results/phase4_7a/H47_*.csv`, `summary_H47_tsch*.csv`, `summary_H46_tsch_recomputed.csv`, `H47_vs_H46_tsch.csv`, `H47_orchestra_fallback.csv` | Experiment H on TSCH with the Orchestra fix, comparison with Phase 4.6 (Section 14.5; `scripts/analyze_phase47a.py`) |
| `experiments/results/phase4_7a/H_orchestra_only*.csv`, `H_three_arms*.csv` | Ablation of the two fixes, three arms with Holm (Section 14.6) |
| `experiments/results/phase4_7a/H_pqfrag_vs_baseline_tsch.csv` | PQ-Frag contribution in the TSCH storm, (c) vs. (a) in each Orchestra arm (finding 10) |
| `experiments/results/phase4_7a/F47_*.csv`, `summary_F47_tsch*.csv` | Experiment F on TSCH with the fixed firmware (Section 14.7) |
| `experiments/results/phase4_7a/E47_*.csv`, `summary_E47_vs_E.csv` | Experiment E on TSCH at RX ≤ 0.75 with the fixed firmware (Section 14.8) |
| `experiments/results/phase4_7a/G_guard_atk_mechanism.csv`, `summary_G_mechanism.csv` | Failure mechanism of the guarded PQ-Frag under attack (Section 14.3) |
| `experiments/results/phase4_7a/p95_seed_ci_all.csv` | Pooled p95 latency with seed-bootstrap 95 % CI for all cells (Section 14.9) |
| `experiments/results/phase4_7a/I1_*.csv`, `summary_I1.csv`, `summary_I1_tests.csv` | Burst mode on chains: handshakes, runs, per-cell statistics, 132 Holm tests (Section 15.2) |
| `experiments/results/phase4_7a/I2_runs.csv`, `I2_nodes.csv`, `summary_I2.csv`, `summary_I2_tests.csv` | Burst mode in the 20-node storm (Section 15.4) |
| `experiments/results/phase4_7a/I2_handshake_times.csv`, `summary_I2_latency*.csv` | I2 latency of successful handshakes and censored time to success (Section 15.4.1) |
| `experiments/results/phase4_7a/I2diag_nodes.csv`, `I2diag_runs.csv`, `summary_I2diag.csv` | I2 burst-mode diagnosis counters (Section 15.4.2) |
| `figures/fig11_tsch_burst_baseline` (`.png` at 300 dpi, `.pdf`) | Figure 11: burst-mode latency on chains, storm PDR and burst/Orchestra overlap |
| `experiments/results/phase4_7a/orchestra_impact_runs.csv`, `orchestra_impact_summary.csv` | Impact scan of the Orchestra defect over all earlier TSCH runs (L10; `scripts/scan_orchestra_impact.py`) |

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

| MAC | Scenario | System | Runs | HSR % [95 % CI] | Median / p95 latency (s) [seed-bootstrap 95 % CI of p95] | Restarts / node | Responder slot-full rejects / run |
|---|---|---|---:|---|---:|---:|---:|
| CSMA | stagger | (a) | 10 | 80.0 [73.7, 85.1] | 10.5 / 61.1 [28.3, 98.8] | 0.6 | 0.0 |
| CSMA | stagger | (c) | 10 | 96.3 [92.6, 98.2] | 4.5 / 15.4 [12.5, 35.5] | 0.1 | 0.0 |
| CSMA | stagger | (d) | 10 | 89.5 [84.3, 93.1] | 6.5 / 20.0 [17.0, 25.5] | 0.3 | 0.0 |
| CSMA | storm | (a) | 10 | 26.8 [21.0, 33.6] | 22.9 / 65.5 [51.1, 76.4] | 2.0 | 2.8 |
| CSMA | storm | (c) | 10 | 37.9 [31.3, 45.0] | 7.8 / 41.7 [24.2, 65.4] | 1.7 | 47.8 |
| CSMA | storm | (d) | 10 | 33.7 [27.3, 40.7] | 12.2 / 71.0 [26.0, 81.6] | 1.9 | 53.1 |
| TSCH | storm | (a) | 10 | 21.1 [15.9, 27.4] | 267.2 / 774.3 [575.5, 875.0] | 0.8 | 0.0 |
| TSCH | storm | (c) | 10 | 27.4 [21.5, 34.1] | 73.8 / 671.1 [365.1, 704.1] | 1.2 | 23.3 |
| TSCH | storm | (d) | 10 | 20.5 [15.4, 26.8] | 76.1 / 380.8 [282.3, 488.0] | 1.2 | 8.0 |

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
  is significant after the Holm correction. The TSCH values were measured with the
  Orchestra defect; with the fixed rule, (c) vs. (a) is given in finding 10
  (Section 6.1) and Section 14.6.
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
  **Phase 4.7a correction:** the stranded per-neighbour queue is the signature of an
  Orchestra scheduler defect (contiki-ng/contiki-ng issue #3354, Section 14.1), not of
  the handshake load alone; the TSCH recovery result of this section is affected
  (limitation L10).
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

### 11.5 Phase 4.6 sources: guard and admission control

`scripts/m4_footprint.py` was re-run on the Phase 4.6 sources (52 objects, 0 warnings).
The harness now also calls the admission check (Section 13).

| Change vs. Section 11.3 | Flash (B) | Static RAM (B) |
|---|---:|---:|
| PQ-Frag guard code (chain hashing, guarded sender/receiver) | +3,222 | 0 |
| Guard state in `pqf_tx_t` / `pqf_rx_t` (2 × 96 links of 8 B, pool of 4 × 384 B alternatives) | 0 | +3,336 |
| Admission control (`adaptive/admission.c`) and its state | +242 | +40 |

| System | Back-end | Flash (B) | Static RAM (B) | Peak stack (B) | CC2652R RAM (%) | nRF52840 RAM (%) |
|---|---|---:|---:|---:|---:|---:|
| (a) ML-KEM + ML-DSA | clean | 36,005 | 28,896 | 52,280 | 99.1 | 31.0 |
| (a) ML-KEM + ML-DSA | m4fstack | 62,951 | 28,896 | 5,500 | 42.0 | 13.1 |
| (b), (c) KEM-Auth (+ PQ-Frag) | clean | 29,337 | 28,896 | 10,200 | 47.7 | 14.9 |
| (b), (c) KEM-Auth (+ PQ-Frag) | m4fstack | 39,147 | 28,896 | 2,676 | 38.5 | 12.0 |
| (d) Full adaptive | clean | 37,933 | 28,896 | 21,248 | 61.2 | 19.1 |
| (d) Full adaptive | m4fstack | 67,721 | 28,896 | 3,700 | 39.8 | 12.4 |

- The peak stack is unchanged: guard hashing (SHAKE128 incremental) runs outside the
  decapsulation call chain.
- The transport structures are shared by all systems, so the guard state is counted for
  (a) and (b) too, although RAW transfers never use it. A RAW-only build keeps the
  Section 11.3 RAM figures; the guard costs a PQ-Frag node 3.3 KB of RAM and 3.2 KB of
  flash.
- Flash stays ≤ 18.8 % of every part. The portable-code signature baseline now needs
  99.1 % of the CC2652R's RAM; KEM-Auth with the guard needs 47.7 %.

---

# Phase 4.6

Phase 4.6 closes three remaining gaps.

1. **Fragment-level DoS.** PQ-Frag now has a keyless guard against forged NACKs and block
   injection (`docs/ARCHITECTURE.md`, Section 2.4). Experiment G evaluates it under an
   active on-path adversary (Section 12).
2. **Re-keying storm.** The adaptive controller gains congestion-aware admission control
   (`docs/ARCHITECTURE.md`, Section 3.6). Experiment H evaluates it in the 20-node storm of
   Section 10 (Section 13).
3. **Corrected baselines.** Every Phase 4 table and figure now uses the MTU-safe
   1152-byte RAW baselines (Section 2; Fig. 1–4 regenerated).

Unit tests: `test_pqfrag` (215 checks, including forged-NACK floods, corrupted, out-of-order
and look-ahead block injection, replay and a 200-seed fuzz), `test_controller` (4,006 checks,
including the admission back-off bounds) and `test_handshake` (94 checks) all pass with
`-Wall -Wextra -Wpedantic -Werror`.

## 12. Active PQ-Frag DoS: Guard vs. No Guard (Experiment G)

### 12.1 Setup

- **Topology and runs:** 3-hop chain (4 motes), lossless links (PRR 1.0, so every failure
  is caused by the attack), CSMA and TSCH, system (c) KEM-Auth + PQ-Frag at ML-KEM-512
  with k = 2. 20 seeds × 3 handshakes per run (45 s apart, respecting the responder's INIT
  rate limit), up to 2 restarts per handshake. 160 runs, all completed.
- **Adversary:** node 3, the forwarder next to the initiator, compromised and on-path for
  both directions (`src/node/pqcw-attack.c`, modes 4 + 8). For every PQ-Frag DATA block it
  forwards, it injects, with the source address spoofed to the legitimate peer:
  - a corrupted copy of the next block (index + 1, payload bit-flipped), sent ahead of the
    genuine one (poisoning);
  - on the last block of each round, 4 forged NACKs requesting every block, with the
    observed round number and, for guarded transfers, the observed anchor echo (NACK flood).
  This is the strongest injection an on-path node can do without dropping packets; a
  dropping forwarder can always deny service and is out of scope.
- **Scenarios:** unguarded PQ-Frag (Phase 4 wire format) and guarded PQ-Frag, each without
  and with the attack (`guard 1` / `atk 12` serial commands; one firmware).
- **Metrics:**
  - HSR: both parties report `OK`.
  - Honest application bytes: UDP payload sent by initiator and responder per handshake
    attempt. The amplification factor divides it by the no-attack mean of the same
    transport.
  - Radio energy of the honest nodes 1, 2 and 4 (Section 1.3 model, background-corrected).
  - Bytes injected by the adversary.
- **Statistics:** Fisher exact (HSR) and Mann-Whitney U (bytes, energy), Holm-corrected over
  the 18 tests of `summary_G_tests.csv`; 95 % Wilson / bootstrap CIs.

### 12.2 Results (Fig. 9)

| MAC | Scenario | HSR % [95 % CI] | Honest bytes / handshake | Amplification (mean, max) | Honest radio energy (mJ) | Injected bytes |
|---|---|---|---:|---|---:|---:|
| CSMA | no guard, no attack | 100 [94, 100] | 3,797 | 1.00 | 14.5 | – |
| CSMA | no guard, attack | **0** [0, 6] | 17,411 | 4.59×, 7.78× | 62.8 | 16,874 |
| CSMA | guard, no attack | 100 [94, 100] | 4,640 | 1.00 | 17.1 | – |
| CSMA | guard, attack | **70.0** [57.5, 80.1] | 11,542 | 2.49×, 3.62× | 45.7 | 11,096 |
| TSCH | no guard, no attack | 100 [94, 100] | 3,357 | 1.00 | 8.4 | – |
| TSCH | no guard, attack | **0** [0, 6] | 20,329 | 6.06×, 10.95× | 39.9 | 19,862 |
| TSCH | guard, no attack | 100 [94, 100] | 3,973 | 1.00 | 9.8 | – |
| TSCH | guard, attack | **78.3** [66.4, 86.9] | 11,346 | 2.86×, 4.76× | 27.5 | 11,249 |

**Without the guard the attack is total.**
- Not one of 120 attacked handshakes completes. Poisoned look-ahead blocks are accepted
  first, so the reassembled message is wrong, KEM-Auth's MAC check fails and the
  handshake restarts. Forged full NACKs make the sender resend every block each round
  until its round limit.
- The honest nodes send 4.6× (CSMA) and 6.1× (TSCH) their normal bytes, up to 11×.

**With the guard, 70 % (CSMA) and 78 % (TSCH) complete under the same attack.**
- HSR: p_Holm = 4.4·10⁻¹⁷ (CSMA) and 2.9·10⁻²⁰ (TSCH) vs. no guard under attack.
- Forged blocks never enter a message: on average 14.8 (CSMA) and 3.7 (TSCH) forged blocks
  per handshake are rejected by the hash chain, and the pool resolves 5.5 conflicts per
  handshake on CSMA. Across all 120 attacked guarded handshakes, KEM-Auth reported 0
  processing errors (unguarded: 203 errors and 116 restarts), so no forged or corrupted
  message reached the handshake layer.
- Forged NACKs are contained: 4.5–9.0 per handshake are dropped as stale and 3.9–8.3
  are merged into a running round. Once the budget is spent, retransmissions are clipped
  to ⌈cnt / 4⌉ blocks per round (6.8–7.7 clipping events per handshake).
- Amplification is bounded: honest bytes fall from 17.4 kB to 11.5 kB (CSMA,
  p_Holm = 1.1·10⁻⁵, δ = −0.51) and from 20.3 kB to 11.3 kB (TSCH, p_Holm = 3.8·10⁻¹³,
  δ = −0.80). The worst handshake reaches 3.6× (CSMA) and 4.8× (TSCH) instead of 7.8× and
  11.0×. The attacker pays 0.60–0.62 extra honest bytes per injected byte (no guard:
  0.74–0.83), so the attack is not an amplifier.
- Honest radio energy drops by 27 % (CSMA, p_Holm = 1.4·10⁻³) and 31 % (TSCH,
  p_Holm = 1.4·10⁻³).

**Residual failures.** The remaining failures come from channel saturation, not from
accepted forgeries.
- The adversary's own traffic (≈ 11 kB per handshake, about one forged block per
  genuine one) congests the 3-hop path and loses genuine blocks. Repair then runs into the
  clipped budget and the 8-round limit.
- On CSMA, all 18 failures are handshakes the responder never completed (M1 or M2 not
  delivered before the deadline).
- On TSCH, all 13 failed handshakes were completed by the responder: both parties derived
  the session key, but the initiator never received the PQ-Frag ACK of M3 before its
  deadline. The strict HSR definition counts them as failures.

**Cost of the guard without attack.**
- +22.2 % honest bytes (CSMA) and +18.4 % (TSCH), from 20 B per block and 4 B per NACK/ACK.
- +18.6 % and +16.9 % honest radio energy (p_Holm ≤ 1.2·10⁻¹⁹).
- Median latency +14.7 % (CSMA, 3.66 vs 3.19 s) and +14.5 % (TSCH, 10.8 vs 9.4 s).
- HSR is unchanged (100 % in both).

## 13. Re-keying Storm Mitigation: Admission Control (Experiment H)

### 13.1 Setup

- **Scenario:** the Experiment F storm (Section 10.1) unchanged: the same 20-mote layout,
  UDGM RX 0.90, 32-byte readings every 15 s from all 19 sensors, and every sensor starting
  its handshake at a uniform random offset within 30 s (CSMA) or 120 s (TSCH).
- **Firmware:** Phase 4.6 mesh firmware (`*_mesh46.cooja`) with network-health counters:
  RPL parent switches (`RPL_CALLBACK_PARENT_SWITCH`) and TSCH network leaves
  (`TSCH_CALLBACK_LEAVING_NETWORK`, i.e. synchronisation losses), read at the phase
  boundaries.
- **Systems:** (a) 1152-byte RAW baseline, (c) KEM-Auth + PQ-Frag, (d) full adaptive
  without admission control (identical to Experiment F) and (d) with admission control
  (`adm 1`, Section 3.6 of `docs/ARCHITECTURE.md`). The guard is off, as in Experiment F.
- **Admission control:** before a handshake start or restart, a sensor checks four
  signals: no preferred parent or no TSCH association, parent link ETX > 2.0, fewer than
  4 free queue buffers, and a parent switch within the last 60 s (CSMA) / 120 s (TSCH). If
  any is set, it defers by a uniform random delay in [1, w] s with w = base · 2^attempts
  (CSMA: base 8 s, cap 120 s; TSCH: base 30 s, cap 480 s). After a total deferral of
  300 s (CSMA) / 900 s (TSCH) it starts regardless (forced admission).
- **Measurement window:** the storm phase must cover window + maximum deferral +
  handshake deadline. On CSMA the Experiment F limit (630 s) already equals this bound. On
  TSCH it does not (1320 s < 1920 s): in a first set of TSCH admission runs, 62 of 190
  handshakes were still pending when the phase ended. These runs were discarded and all 10
  TSCH admission runs were repeated with a 2220 s limit (`H_ADM_EXTRA_S` in
  `scripts/run_experiments.py`). Runs without admission resolve every handshake within
  1020 s, so the limit does not affect them.
- **Runs:** 10 seeds × 4 systems × 2 MACs = 80 runs, all completed; every handshake was
  resolved (success or deadline/transport failure) within the storm phase.
- **Metrics:** as in Section 10.1, plus RPL parent switches per sensor per 100 s of storm
  (a rate, because admission lengthens the storm phase) and TSCH leaves per run. Latency
  is measured from the actual handshake start, so it excludes the admission deferral.
  Tests: Mann-Whitney U on per-run values, (d) + admission vs. (d), (a) and (c) for HSR,
  storm and cool-down PDR, switch rate, TSCH leaves and energy; Holm over all 33 tests.

### 13.2 Results (Fig. 10)

`summary_H.csv`, `summary_H_tests.csv`, `H_runs.csv`, `H_nodes.csv`.

| MAC | System | HSR % [95 % CI] | Median latency (s) | PDR storm % [95 % CI] | PDR cool-down % [95 % CI] | Parent switches / node / 100 s | TSCH leaves / run | Storm phase (s) | Extra energy / node (mJ) |
|---|---|---|---:|---|---|---:|---:|---:|---:|
| CSMA | (a) | 26.8 [21.0, 33.6] | 22.9 | 30.5 [27.0, 33.9] | 84.2 [78.4, 89.0] | 7.5 | – | 327 | 101 |
| CSMA | (c) | 37.9 [31.3, 45.0] | 7.8 | 42.2 [34.0, 53.2] | 73.3 [62.0, 84.0] | 22.6 | – | 311 | 103 |
| CSMA | (d) | 33.7 [27.3, 40.7] | 12.2 | 35.3 [31.0, 40.5] | 78.5 [68.6, 86.5] | 16.4 | – | 318 | 85 |
| CSMA | (d) + admission | **55.8** [48.7, 62.7] | 8.0 | **62.2** [53.4, 70.7] | **96.0** [91.9, 99.1] | 15.3 | – | 561 | 116 |
| TSCH | (a) | 21.1 [15.9, 27.4] | 267.2 | 20.0 [16.3, 24.0] | 19.8 [13.3, 26.3] | 0.92 | 25.8 | 1014 | 11.3 |
| TSCH | (c) | 27.4 [21.5, 34.1] | 73.8 | 33.5 [26.9, 41.5] | 29.5 [24.2, 34.5] | 1.15 | 12.6 | 1016 | 13.5 |
| TSCH | (d) | 20.5 [15.4, 26.8] | 76.1 | 26.1 [20.7, 32.6] | 23.4 [18.4, 29.4] | 0.90 | 17.2 | 1017 | 8.0 |
| TSCH | (d) + admission | 19.5 [14.5, 25.7] | 31.0 | 31.5 [22.2, 42.9] | 26.8 [20.3, 33.6] | 0.61 | 16.7 | 1902 | 8.6 |

Before the storm, background PDR is 100 % (CSMA) and 99.8 % (TSCH) in every cell. The
firmware without admission reproduces all 60 Experiment F storm runs exactly (HSR and
background PDR per seed, CSMA and TSCH), so the health counters do not perturb the network.

**CSMA: admission control turns the storm into a partial recovery.**
- HSR rises from 33.7 % to 55.8 %. Against (d) without admission this difference is
  borderline and not statistically significant after the Holm correction (p = 0.002,
  p_Holm = 0.061, δ = 0.81); against (a) it is significant (p_Holm = 0.0096, δ = 0.96). The gain comes from the deep subtree: depth-2 sensors
  succeed in 90 % of handshakes (52.5 % without admission), depth 3 in 56.7 % (10 %),
  depths 4–5 in 13–20 % (0–4 %).
- Background traffic suffers much less. Storm PDR is 62.2 % vs. 35.3 % (p_Holm = 0.014,
  δ = 0.94); vs. (a) 30.5 % (p_Holm = 0.006, δ = 1.0). PDR of the deep subtree
  (depth ≥ 3) during the storm is 38.9 % vs. 6.4 %.
- The network recovers: after re-keying PDR returns to 96.0 % (78.5 % without admission,
  p_Holm = 0.049, δ = 0.84; (a): 84.2 %), and parent switches in the cool-down fall to
  6.3 per run (10.9 for (d), 51.2 for (a)).
- Handshakes no longer collapse at the transport layer. Without admission, 114 of 126
  failed handshakes of (d) end in a PQ-Frag transmit failure and each sensor restarts
  1.9 times on average; with admission, no handshake fails at the transport layer, restarts
  drop to 0.08 per sensor and all 84 failures are deadline expiries of deep sensors.
- Admission does not lower the parent-switch rate during the storm (15.3 vs. 16.4 per node
  per 100 s, n.s.): it acts on the symptoms of congestion, and RPL keeps reacting to the
  congestion that remains.
- Cost: the storm phase lasts 561 s instead of 318 s. Each run defers 106 handshake starts
  or restarts (184 s per sensor on average; 4 forced admissions). The 95th-percentile
  latency of successful handshakes grows to 166 s (71 s), and the background-corrected
  extra energy per node rises by 37 % (116 vs. 85 mJ, n.s.), because more handshakes run
  to completion over a longer phase.

**TSCH: admission control does not prevent the collapse** *(Phase 4.6 firmware;
superseded by Section 14.5, see the correction at the end of this section).*
- HSR is unchanged (19.5 % vs. 20.5 %, n.s.), and so are storm PDR (31.5 % vs. 26.1 %) and
  cool-down PDR (26.8 % vs. 23.4 %). No HSR or PDR difference between any two TSCH
  systems is significant after the Holm correction.
- Admission is active: each run defers 118 starts or restarts (680 s per sensor on
  average; 6.7 forced). It lowers the parent-switch rate by 32 % (0.61 vs. 0.90 per node
  per 100 s; p_Holm = 0.0495, δ = −0.84) and the median latency of successful handshakes
  from 76 s to 31 s.
- But TSCH synchronisation is lost regardless: 12.6–25.8 leaves per run for every system,
  16.7 with admission vs. 17.2 without (n.s.). After the last handshake has resolved,
  background PDR stays at 20–30 % for all systems through the 300 s cool-down, i.e. the
  network does not recover even without handshake load (as in Section 10).
- **Superseded (Phase 4.7a, Section 14).** The Phase 4.6 interpretation attributed this
  to reactive signals and "the single shared cell of the 6TiSCH minimal schedule". That
  was wrong: all TSCH runs use Orchestra (EB 397, receiver-based unicast 17, common 31
  slots), not the minimal schedule. The missing recovery is caused by a defect of the
  Orchestra RPL non-storing rule (contiki-ng/contiki-ng issue #3354): after an RPL parent
  switch, unicast frames to the former parent are queued for a removed Tx cell and never
  sent, they hold the 8 shared queue buffers, DAO-ACKs are lost, nodes detach and leave
  TSCH. The TSCH results of this section therefore measure the defective scheduler rule
  and are replaced by Section 14.5, which repeats them with the fix (PR #3355).

## 14. Phase 4.7a: TSCH Storm Diagnosis and Corrections

Phase 4.7a was planned as a TSCH burst-mode sub-matrix (Orchestra with
`TSCH_CONF_BURST_MAX_LEN` 4 and 8). Before it, four diagnostic checks were run on the
Phase 4.6 results (Sections 14.1–14.4). The first one found an implementation defect in
the Orchestra rule used by every TSCH run, so the burst matrix was postponed, the defect
was fixed, and the TSCH part of Experiment H was re-run (Section 14.5). The burst matrix
itself is not part of this section.

### 14.1 Why TSCH does not recover after the storm: an Orchestra defect

**Scheduler.** All TSCH runs of Phases 4–4.6 use Orchestra (`MODULES += os/services/orchestra`,
default rule set of Contiki-NG develop @ b6492b2), not the 6TiSCH minimal schedule:

| Rule | Slotframe | Length | Cells |
|---|---|---|---|
| `eb_per_time_source` | 0 | 397 | 1 Tx (own EB), 1 Rx (time source's EB) |
| `unicast_per_neighbor_rpl_ns` | 1 | 17 | receiver-based (`ORCHESTRA_UNICAST_SENDER_BASED` = 0): Rx at hash(self), shared Tx at hash(neighbour) |
| `default_common` | 2 | 31 | 1 shared Tx/Rx cell (broadcast, RPL control, fallback) |

The hash is the last link-layer address byte (`ORCHESTRA_LINKADDR_HASH`), without the
collision-free option, so in the 20-node layout nodes 1/18, 2/19 and 3/20 share a unicast
timeslot. Other TSCH settings: keep-alive 12 s, desynchronisation threshold 120 s,
8 queue entries per neighbour, 8 queue buffers ((c), (d)) or 24 ((a)), no link-layer
security, burst mode off (`TSCH_CONF_BURST_MAX_LEN` = 0).

**Method.** Seed 1 of the TSCH storm for (c) and (d) + admission was replayed with a
diagnosis build (`PQCW_DIAG=1`, `logs/runs/Hdiag`) that prints every 10 s the TSCH
association, time source, RPL parent and rank, free queue buffers, the global, EB and
per-neighbour queue lengths and whether a unicast Tx cell exists to each queued neighbour,
plus every DS6 neighbour addition and removal. A 600 s recovery phase without handshakes
was appended after the storm. The handshake traces (`PQCW_HS`) are identical to the
Experiment H runs (same md5), so the instrumentation does not change the runs.

**Observation.**

| Run | Phase | Persistent per-neighbour queues (≥ 90 % of the phase) | Packets held in them | Mean global queue per node |
|---|---|---|---|---|
| (c) | warm-up | 2 | 10 | 0.60 |
| (c) | storm | 3 | 21 | 3.16 |
| (c) | recovery (600 s) | 18 | 91 of 152 buffers | 4.51 |
| (d) + adm. | warm-up | 2 | 11 | – |
| (d) + adm. | storm | 5 | 31 | – |
| (d) + adm. | recovery (600 s) | 10 | 65 | – |

- Every persistent queue belongs to a neighbour **without a unicast Tx cell**
  (`txl = 0`, no Tx link at its receiver timeslot), and none of those neighbours was ever
  removed from the DS6 neighbour table (86 additions, 0 removals).
- Each such queue starts at a **time-source change** of the sending node to another parent
  while the old time source stays a neighbour; e.g. node 4 switched from 9 to 7 at
  t = 191 s and its packets to 9 are stranded from then on (also 20: 2→18, 9: 4→13,
  7: 8→11).
- EBs and keep-alives are not starved by queue priority: the EB queue never holds more
  than 1 frame. Of the 21 TSCH leaves after the warm-up, 20 occur on nodes that have no
  RPL parent and therefore no time source (detached nodes send no keep-alive), and 1 on a
  node with no free queue buffer.
- During recovery, nodes fall into three classes: without an RPL parent (PDR 0),
  relays whose buffers are held by stranded packets (global queue ≈ 7, PDR 15–85 %), and
  wedged nodes (no transmission at all, 0 free buffers; nodes 13 and 18 in run (c)).

**Root cause.** In `orchestra-rule-unicast-per-neighbor-rpl-ns.c` (develop @ b6492b2):

1. `neighbor_updated()` adds a shared Tx cell at hash(neighbour) for every DS6 neighbour,
   and `new_time_source()` adds one for the new time source as well.
2. On a time-source change, `new_time_source()` calls `remove_uc_link(old)`, which removes
   **all** links at the old time source's timeslot (`tsch_schedule_remove_link_by_offsets`),
   although the old time source is usually still a DS6 neighbour (and may share the
   timeslot with another neighbour).
3. `select_packet()` assigns every unicast data frame to the unicast slotframe at
   hash(receiver) without checking that a Tx cell exists there. Frames to that neighbour
   are therefore queued, never transmitted and never dropped.

The stranded frames occupy queue buffers, which are a shared pool of 8. With TSCH and RPL
the time source follows the preferred parent, so every parent switch to another neighbour
can strand a neighbour queue. Downward DAO-ACKs and source-routed packets to the old
parent are lost, RPL reports "local repair (DAO max rtx)" (88 and 129 times in the two
storms, 32 and 32 in recovery), nodes detach, a detached node has no time source and
sends no keep-alive, and 120 s later it leaves TSCH (desynchronisation). Since nothing
releases the stranded buffers, the network does not recover when the load ends. This is
an implementation defect of the scheduler rule, not a capacity limit of TSCH and not a
property of the handshake protocols: the handshake storm only triggers the parent
switches that expose it.

**Upstream status.** The defect is reported as contiki-ng/contiki-ng issue
[#3354](https://github.com/contiki-ng/contiki-ng/issues/3354) ("Orchestra rpl_ns: unicast
to a former time source is never sent and blocks the whole TSCH queue"), with fix
[PR #3355](https://github.com/contiki-ng/contiki-ng/pull/3355) ("Orchestra rpl_ns: do not
stall unicast to neighbors without a Tx link"). Both were opened by the author of this
work; at the time of writing (2026-12-26) both are open, the PR is not merged and has no
review, and the develop branch (b6492b2, the version vendored under `third_party/`) still
contains the defect. Related older issues on the same rule are
[#1548](https://github.com/contiki-ng/contiki-ng/issues/1548) (unicast fallback and
keep-alive handling in `new_time_source`) and
[#889](https://github.com/contiki-ng/contiki-ng/issues/889) (Orchestra improvement
proposal); neither addresses the removal of a still-needed Tx cell.

**Fix used from Phase 4.7a on.** `src/node/orchestra-rule-unicast-rpl-ns-pr3355.c` is the
develop rule with PR #3355 applied unchanged (`third_party/` is not modified), enabled with
`PQCW_FIX47=1` through `ORCHESTRA_CONF_RULES`:

- `select_packet()` claims a unicast frame only if a Tx cell exists at hash(receiver)
  (`has_tx_link_to()`); otherwise the frame falls through to `default_common`.
- `new_time_source()` removes the old time source's cell only if the old time source is
  no longer a DS6 neighbour (`uip_ds6_nbr_ll_lookup() == NULL`).

The only additions to the PR are the renamed rule symbol and a counter of frames that fall
through to the common slotframe (`PQCW_ORC` lines). The PR does not add reference
counting of shared cells; a cell that serves two neighbours with the same hash can still
be removed when one of them leaves, but frames to the other one then fall through to the
common slotframe instead of being stranded. Slotframe lengths, channel offsets and the
receiver-based mode are unchanged.

**Validation (2 runs, `logs/runs/Hdiag47`, same seed, storm and 600 s recovery).**

| Run | Firmware | Handshakes OK (of 19) | Background PDR warm-up / storm / recovery | Persistent queues storm / recovery | TSCH "can't send packet" | DAO max-rtx repairs | Frames to the common slotframe |
|---|---|---|---|---|---|---|---|
| (c) | Phase 4.6 | 5 | 99.7 / 38.4 / 35.8 % | 3 / 18 | 2491 | 120 | – |
| (c) | PR #3355 | 11 | 100 / 61.6 / 98.9 % | 0 / 0 | 760 | 73 | 0 |
| (d) + adm. | Phase 4.6 | 3 | 99.7 / 44.3 / 41.2 % | 5 / 10 | 3788 | 161 | – |
| (d) + adm. | PR #3355 | 10 | 100 / 63.7 / 80.6 % | 0 / 0 | 958 | 94 | 0 |

With the fix, no neighbour queue is stranded in any phase and no node is wedged. The
network recovers after the storm ((c): 98.9 % PDR in the recovery phase). No frame needed
the common-slotframe fallback in these runs: no DS6 neighbour was removed, so the guarded
`remove_uc_link()` never ran and every time source kept its Tx cell. The remaining
"can't send packet" events are genuine queue-full drops during the storm. TSCH leaves
still occur (10 and 23); all of them are on nodes that lost their RPL parent in the
storm (no time source), none on a node with exhausted buffers (Section 14.5).

### 14.2 Guard overhead without attack (Experiment G)

Without an attacker the guarded PQ-Frag sends 18–22 % more bytes and uses 17–19 % more
radio energy than the unguarded one (Section 12.2). The overhead is deterministic on TSCH
and is broken down below for one 3-hop handshake (block payload 141 B unguarded, 121 B
guarded; M1 1593 B, M2 1574 B, M3 22 B).

| Component | Unguarded | Guarded | Δ bytes | Share of Δ |
|---|---|---|---|---|
| Handshake payload | 3189 B | 3189 B | 0 | 0 % |
| Blocks (M1/M2/M3) | 12/12/1 | 14/14/1 | – | – |
| Per-block guard field (anchor 8 + chain link 8 + length 2 + block payload 2 B) | – | 29 × 20 B | +580 B | 94.2 % |
| Extra block headers (4 extra blocks × 6 B) | – | – | +24 B | 3.9 % |
| ACK anchor echo (3 ACKs × 4 B) | – | – | +12 B | 1.9 % |
| NACKs and extra rounds | 0 | 0 | 0 | 0 % |
| **Total on TSCH** | **3357 B** | **3973 B** | **+616 B (+18.3 %)** | 100 % |

- The overhead is the per-block authentication field (94 %) and the smaller block payload
  it leaves, which needs 4 more blocks (2 per long message). The guard opens no extra round
  and sends no extra NACK without an attacker.
- On CSMA, the difference is 842 B: the same 616 B plus 226 B of additional MAC-layer
  retransmissions of the 4 extra blocks (mean 3797 B unguarded vs. 4640 B guarded).
- Radio energy follows the MAC bytes: +16.9 % energy for +17.3 % MAC bytes
  (10871 → 12752 B), and +16 frames = 4 blocks × 2 frames × 2 honest transmitters.

### 14.3 Failures of the guarded PQ-Frag under attack (Experiment G)

All 31 failed guarded handshakes under attack (18 CSMA, 13 TSCH, of 80) were classified
from logs. All 40 guarded-attack runs (20 seeds × 2 MACs) were replayed with the diagnosis
build (`logs/runs/Gdiag_all`); every replay has the same handshake trace as the original
Experiment G run (40/40 identical `PQCW_HS` lines), so the diagnosis counters describe the
original failures. `G_guard_atk_mechanism.csv`, `summary_G_mechanism.csv`.

| MAC | Failed | Mechanism | Final status | Restarts | Round at `FAILED` (median) | Message exhausted | Time to `FAILED` (median) | Hang until deadline (median) |
|---|---:|---|---|---:|---:|---|---:|---:|
| CSMA | 18 | round limit, `FAILED` ignored | `FAIL_DEADLINE` 18 | 0 | 9 | M1: 18 | 6.3 s | 294 s |
| TSCH | 13 | round limit, `FAILED` ignored | `FAIL_DEADLINE` 13 | 0 | 9 | M1: 6, M3: 7 | 21.9 s | 878 s |

- **One mechanism, measured in all 31 cases.** Each forged NACK that reaches the sender
  after a round opens a new round. The guard rate-limits NACKs per round and bounds the
  amplification, but every accepted NACK still uses up one of the 8 rounds
  (`PQF_MAX_ROUNDS`). In every failed handshake a NACK opened round 9, and
  `pqf_tx_on_feedback()` returned `PQF_EV_FAILED`.
- **No other mechanism occurs.** No RTO failure (0), no responder-side transfer failure
  (0), no restart (0), and no handshake that ended at the deadline without a preceding
  `FAILED` event. The 31 failures are therefore not deadline or RTO failures in origin; the
  deadline is only where the hung handshake ends.
- **Implementation defect (fixed in Phase 4.7a):** `pqc-node.c` handled only `DONE` and
  `RESEND` on the feedback path and ignored `PQF_EV_FAILED`. The transfer then stayed
  failed silently and the handshake hung until its 300 s / 900 s deadline instead of
  failing at once with `FAIL_TX` (or restarting). Restarts are off in Experiment G, so the
  HSR is the same either way; only the failure time differs. `PQCW_FIX_FAILED=1` (default
  with `PQCW_FIX47=1`) now handles it like an RTO failure.
- **Correction of the earlier diagnosis.** The first diagnosis (4 replays: CSMA seeds 1
  and 11, TSCH seeds 1 and 10) stated that all 13 TSCH failures exhaust the single-block
  M3 after both sides have derived the key. With all 20 TSCH seeds replayed, 7 of the 13
  exhaust M3 in this way and 6 exhaust M1, as on CSMA. The mechanism (round limit, ignored
  `FAILED`, hang to the deadline, no restart) is unchanged.
- The guard design is not changed in Phase 4.7a. A NACK budget that does not consume
  rounds (or an authenticated NACK) would remove the remaining lever; this is left for a
  later phase.

### 14.4 Wording of the CSMA admission result

The CSMA HSR difference between (d) + admission and (d) (p = 0.002, p_Holm = 0.061) was
not stated explicitly as non-significant. Section 13.2, finding 9 and
`docs/ARCHITECTURE.md` Section 3.6 now state it as "borderline, not statistically
significant after the Holm correction".

### 14.5 Experiment H on TSCH with the fix

**Setup.** Identical to the Experiment H TSCH runs (Section 13.1): same layout, UDGM RX
0.90, background traffic, storm start window (120 s), seeds 1–10, measurement windows
(storm limit 1320 s; 2220 s for (d) + admission), 300 s cool-down, admission parameters,
QUEUEBUF, no link-layer security, burst mode off, guard off. The **only differences** are
the two `PQCW_FIX47` fixes (firmware `*_mesh47.cooja`): the Orchestra rule with PR #3355
and the PQ-Frag feedback-path failure handling. Orchestra slotframes (397/17/31) and the
receiver-based unicast mode are unchanged. 40 runs, all completed; every handshake was
resolved within the storm phase. Latency percentiles pool the successful handshakes of all
10 seeds of a system (p95 over the pooled set, not a mean of per-seed p95 values).

**Phase 4.6 vs. Phase 4.7a (TSCH, means over 10 runs; p_Holm over the 24 tests of this
table, Mann-Whitney U on per-run values, Cliff's δ).**

| System | Metric | Phase 4.6 (defect) | Phase 4.7a (fixed) | p_Holm | δ |
|---|---|---:|---:|---:|---:|
| (a) baseline | HSR | 21.1 % | 31.1 % | 0.056 | 0.62 |
| | storm PDR | 20.0 % | 30.2 % | 0.035 | 0.74 |
| | cool-down PDR | 19.8 % | 64.9 % | 0.008 | 0.90 |
| (c) KEM-Auth + PQ-Frag | HSR | 27.4 % | 51.6 % | 0.005 | 0.94 |
| | storm PDR | 33.5 % | 39.8 % | 0.24 | 0.42 |
| | cool-down PDR | 29.5 % | 70.4 % | 0.004 | 0.98 |
| (d) full adaptive | HSR | 20.5 % | 39.0 % | 0.014 | 0.85 |
| | storm PDR | 26.1 % | 37.6 % | 0.056 | 0.66 |
| | cool-down PDR | 23.4 % | 67.7 % | 0.004 | 0.98 |
| (d) + admission | HSR | 19.5 % | 51.1 % | 0.005 | 0.94 |
| | storm PDR | 31.5 % | 57.2 % | 0.032 | 0.76 |
| | cool-down PDR | 26.8 % | 87.6 % | 0.004 | 1.00 |

| System (Phase 4.7a) | HSR [95 % CI] | Latency median / p95 (pooled) [seed-bootstrap 95 % CI of p95] | Parent switches per node per 100 s | TSCH leaves per run | Extra energy per node |
|---|---|---|---|---:|---:|
| (a) | 31.1 % [24.9, 38.0] | 280 / 767 s [687, 842] | 2.42 (4.6: 0.92) | 31.6 (25.8) | 59.2 mJ (11.3) |
| (c) | 51.6 % [44.5, 58.6] | 304 / 778 s [747, 821] | 2.58 (1.15) | 28.4 (12.6) | 56.6 mJ (13.5) |
| (d) | 39.0 % [32.3, 46.0] | 362 / 783 s [720, 877] | 2.42 (0.90) | 28.7 (17.2) | 55.9 mJ (8.0) |
| (d) + adm. | 51.1 % [44.0, 58.1] | 112 / 716 s [613, 831] | 1.93 (0.61) | 35.6 (16.7) | 80.7 mJ (8.6) |

- **The network now recovers.** Cool-down PDR rises from 20–30 % to 65–88 % for every
  system (p_Holm ≤ 0.008, δ ≥ 0.90), and HSR rises for every system (significant for
  (c), (d) and (d) + admission; (a) borderline, p_Holm = 0.056). No frame needed the
  common-slotframe fallback in any of the 40 runs (`H47_orchestra_fallback.csv`), i.e. the
  fix acts entirely through the guarded cell removal.
- **The storm itself is still hard on TSCH.** Storm PDR stays at 30–57 %, and HSR at
  31–52 %; HSR falls with depth (e.g. (c): 100 % at depth 1, 50 % at depth 3, 12 % at
  depth 4). Parent switches and TSCH leaves are *higher* than in Phase 4.6, because nodes
  that detach now rejoin and can switch or leave again, while in Phase 4.6 a detached
  node mostly stayed out of the network.
- **Energy is not comparable across the two firmware versions.** The background-corrected
  extra radio energy per node rises from 8–13 mJ to 56–81 mJ: with the defect, stranded
  queues suppressed most transmissions, so the low Phase 4.6 values reflect a blocked
  network, not an efficient one.
- **Admission control on TSCH (fixed firmware).** (d) + admission vs. (d): storm PDR
  57.2 % vs. 37.6 % (p_Holm = 0.017, δ = 0.88); HSR 51.1 % vs. 39.0 % (p = 0.027,
  p_Holm = 0.30, not significant after the Holm correction); cool-down PDR 87.6 % vs.
  67.7 % (p_Holm = 0.33, n.s.). Against (a), HSR (p_Holm = 0.018) and storm PDR
  (p_Holm = 0.004) are significant; against (c), only storm PDR (p_Holm = 0.026; HSR
  51.1 % vs. 51.6 %, n.s.). Each run defers 132 starts or restarts (694 s per sensor on
  average, 4.7 forced admissions) and the storm phase lasts 1900 s instead of 1014 s; the
  extra energy per node is 44 % higher than for (d) (80.7 vs. 55.9 mJ, p_Holm = 0.33,
  n.s.). Holm here is over the 18 TSCH tests of `summary_H47_tsch_tests.csv`.
- **Conclusion.** The Phase 4.6 statement that admission control "does not help on TSCH"
  was an artefact of the scheduler defect. With the fixed Orchestra rule, admission
  control has the same qualitative effect as on CSMA: it significantly protects the
  background traffic during the storm, at the cost of a longer re-keying phase, while its
  HSR gain over (d) is not significant with 10 runs. The Phase 4.6 TSCH results in
  Section 13 and in Fig. 10 are kept for traceability but superseded by this section.

### 14.6 Ablation: which of the two fixes gives the improvement (Experiment H, TSCH)

Section 14.5 applies both `PQCW_FIX47` fixes at once. To separate them, Experiment H on
TSCH was run a third time with the Orchestra fix only: `PQCW_FIX47=1 PQCW_FIX_FAILED=0`
(firmware `*_mesh47o.cooja`; the feedback-path handling of `PQF_EV_FAILED` is compiled
out, the code is not reverted, and the default stays on). Same 4 systems, seeds 1–10 and
parameters as Section 14.5; 40 runs, all completed. `H_orchestra_only.csv`,
`H_orchestra_only_nodes.csv`, `H_three_arms_summary.csv`, `H_three_arms.csv`.

**Three arms (TSCH, means over 10 runs; HSR with Wilson 95 % CI; p95 latency pooled over
all seeds with the seed-bootstrap 95 % CI).**

| System | Arm | HSR % | Storm PDR % | Cool-down PDR % | Latency median / p95 (s) |
|---|---|---|---:|---:|---|
| (a) | Phase 4.6 (defect) | 21.1 [15.9, 27.4] | 20.0 | 19.8 | 267 / 774 [576, 875] |
| | Orchestra fix only | 31.1 [24.9, 38.0] | 30.2 | 64.9 | 280 / 767 [687, 842] |
| | both fixes | 31.1 [24.9, 38.0] | 30.2 | 64.9 | 280 / 767 [687, 842] |
| (c) | Phase 4.6 (defect) | 27.4 [21.5, 34.1] | 33.5 | 29.5 | 74 / 671 [365, 704] |
| | Orchestra fix only | 43.2 [36.3, 50.3] | 47.6 | 78.3 | 289 / 747 [595, 825] |
| | both fixes | 51.6 [44.5, 58.6] | 39.8 | 70.4 | 304 / 778 [747, 821] |
| (d) | Phase 4.6 (defect) | 20.5 [15.4, 26.8] | 26.1 | 23.4 | 76 / 381 [282, 488] |
| | Orchestra fix only | 34.7 [28.3, 41.7] | 44.6 | 63.7 | 303 / 724 [691, 889] |
| | both fixes | 38.9 [32.3, 46.0] | 37.6 | 67.7 | 362 / 783 [720, 877] |
| (d) + adm. | Phase 4.6 (defect) | 19.5 [14.5, 25.7] | 31.5 | 26.8 | 31 / 274 [42, 812] |
| | Orchestra fix only | 50.5 [43.5, 57.6] | 64.4 | 88.7 | 78 / 644 [474, 780] |
| | both fixes | 51.1 [44.0, 58.1] | 57.2 | 87.6 | 112 / 716 [613, 831] |

**Tests.** Mann-Whitney U on per-run values, Cliff's δ, Holm over all 72 tests of
`H_three_arms.csv` (4 systems × 6 metrics: HSR, storm PDR, cool-down PDR, parent-switch
rate, TSCH leaves, extra energy × 3 arm pairs).

- **Orchestra fix only vs. Phase 4.6:** cool-down PDR is significantly higher for every
  system (p_Holm 0.013–0.037, δ 0.90–1.00), and so are the parent-switch rate and the
  extra energy (p_Holm ≤ 0.037). HSR is higher for every system; after the Holm
  correction this is significant only for (d) + admission (p_Holm = 0.035; (a) 0.52,
  (c) 0.32, (d) 0.28).
- **Both fixes vs. Orchestra fix only:** no difference is significant (p_Holm = 1.00 for
  all 24 tests). HSR differs by +0.0 pp (a), +8.4 pp (c), +4.2 pp (d) and +0.5 pp
  ((d) + admission), all n.s.; storm PDR is 7–8 pp *lower* with the `FAILED` handling for
  (c), (d) and (d) + admission (smallest p = 0.038, p_Holm = 1.00, n.s.), consistent with
  failed transfers being detected and restarted earlier, which adds traffic during the
  storm. For (a), which does not use PQ-Frag, both arms are identical in all 10 seeds, as
  expected.
- **Share of the total change (Phase 4.6 → both fixes) already obtained with the Orchestra
  fix alone** (`orchestra_share`): HSR 100 % (a), 65 % (c), 77 % (d), 98 % ((d) +
  admission); cool-down PDR 100 %, 119 %, 91 % and 102 %. The improvement therefore comes
  mostly, and for the post-storm recovery entirely, from the Orchestra fix; the
  contribution of the `FAILED` handling is small and not significant with 10 runs.

**How PR #3355 acts.** The PR changes two places: `select_packet` sends a frame to the
common slotframe when the neighbour has no Tx cell, and `new_time_source` removes the old
time source's cell only if that node is no longer a DS6 neighbour. The fallback counter
(`PQCW_ORC ... fallback`) is 0 in every sample of every fixed mesh and chain run (H47:
3,160 samples in 40 runs; Orchestra-only arm: 3,160 in 40; F47: 237 in 3; E47: 880 in 80).
No frame was ever without a Tx cell, so the whole effect comes from the guarded removal of
the old time source's cell: the cell of a former parent that is still a neighbour is kept,
and the frames queued for it are no longer stranded.

### 14.7 Experiment F on TSCH with the fixed firmware

Experiment F on TSCH (Section 10) is the storm scenario of Experiment H for (a), (c) and
(d), without admission control: same layout, seeds, storm window and parameters. In Phase
4.6, the Experiment H firmware without admission reproduced all 30 Experiment F TSCH runs
per seed (HSR and background PDR). For the fixed firmware this was checked again: three
Experiment F runs with the fixed firmware (`logs/runs/F47`, seed 1, systems (a), (c), (d))
have handshake and network logs byte-identical to the corresponding Section 14.5 runs
(identical MD5 of all `PQCW_` lines, `F47_identity.csv`). The fixed Experiment F TSCH
results are therefore taken from the 30 non-admission runs of Section 14.5
(`F47_tsch_runs.csv`, `F47_tsch_nodes.csv`, `summary_F47_tsch.csv`,
`summary_F47_tsch_tests.csv`; Holm over the 9 tests of that table).

| System | Firmware | HSR % | Storm PDR % | Cool-down PDR % | Latency median / p95 (s) |
|---|---|---:|---:|---:|---|
| (a) | Phase 4.5 | 21.1 | 20.0 | 19.8 | 267 / 774 [576, 875] |
| | fixed | 31.1 | 30.2 | 64.9 | 280 / 767 [687, 842] |
| (c) | Phase 4.5 | 27.4 | 33.5 | 29.5 | 74 / 671 [365, 704] |
| | fixed | 51.6 | 39.8 | 70.4 | 304 / 778 [747, 821] |
| (d) | Phase 4.5 | 20.5 | 26.1 | 23.4 | 76 / 381 [282, 488] |
| | fixed | 39.0 | 37.6 | 67.7 | 362 / 783 [720, 877] |

- HSR rises for all three systems (p_Holm 0.042 (a), 0.007 (d), 0.002 (c)), cool-down PDR
  rises from 20–30 % to 65–70 % (p_Holm ≤ 0.005), and storm PDR rises for (a) and (d)
  (p_Holm 0.023 and 0.042; (c) 33.5 → 39.8 %, p_Holm = 0.12, n.s.).
- The TSCH recovery statements of Section 10.3 and the TSCH bars of Fig. 7 are superseded
  by this table (L10). The CSMA results of Section 10 are unchanged.
- The higher pooled p95 latency with the fixed firmware is not a slowdown: with the
  defect, nodes behind a stranded queue did not complete at all, so the successful set
  was biased towards shallow, early handshakes.

### 14.8 Experiment E on TSCH at RX ≤ 0.75 with the fixed firmware

All four systems at the two TSCH points of Experiment E that the impact scan could not
clear (3 hops, RX 0.75 and 0.70, seeds 1–10) were re-run with the fixed firmware
(`PQCW_FIX47=1`, both fixes; firmware `*_p47.cooja`), 80 runs, all completed.
`E47_handshakes.csv`, `E47_runs.csv`, `summary_E47_vs_E.csv`, `E47_failures.csv`.

| RX | System | Successes, Phase 4.5 → fixed (of 10) | Failures, fixed: deadline / TX | Latency median / p95 (s), fixed |
|---:|---|---|---|---|
| 0.75 | (a) baseline | 9 → 10 | 0 / 0 | 120.3 / 151.6 [131.5, 154.0] |
| | (b) KEM-Auth RAW | 10 → 10 | 0 / 0 | 72.3 / 87.9 [75.3, 96.4] |
| | (c) KEM-Auth + PQ-Frag | 8 → 9 | 0 / 1 | 45.4 / 79.4 [52.5, 87.9] |
| | (d) full adaptive | 10 → 10 | 0 / 0 | 78.3 / 100.0 [82.6, 101.0] |
| 0.70 | (a) baseline | 7 → 6 | 4 / 0 | 147.0 / 161.3 [148.1, 161.4] |
| | (b) KEM-Auth RAW | 5 → 10 | 0 / 0 | 110.4 / 292.6 [113.9, 402.8] |
| | (c) KEM-Auth + PQ-Frag | 8 → 8 | 1 / 1 | 65.2 / 104.5 [73.3, 117.8] |
| | (d) full adaptive | 4 → 7 | 0 / 3 | 110.5 / 143.6 [122.9, 145.1] |

- **The 19 failures do not all disappear.** Of the 19 Phase 4.5 failures, 10 succeed with
  the fixed firmware and 9 still fail; 1 handshake that succeeded in Phase 4.5 now fails
  ((a), RX 0.70, seed 5, `FAIL_DEADLINE`; it had succeeded after 427 s). Total failures:
  19 → 10 of 80 (Fisher p = 0.10, n.s.).
- **The defect contributed to part of the failures.** 59 of the 80 runs have handshake
  traces identical to Phase 4.5 (RX 0.75: 37 of 40; RX 0.70: 22 of 40); the two fixes
  change the outcome or timing of the remaining 21 runs.
  The systems without PQ-Frag, (a) and (b), are affected only by the Orchestra fix (the
  `FAILED` handling is in the PQ-Frag path): their failures fall from 9 to 4.
- **Remaining failures.** The 9 remaining and the 1 new failure
  occur only at RX 0.70 or in a single (c) run at RX 0.75, end with `FAIL_DEADLINE` or
  `FAIL_TX`, and need no common-slotframe fallback (0 in all 880 samples). The logs give
  no indication of a remaining scheduler cause, but they do not classify these failures
  further; at RX 0.70 they are consistent with the channel loss.
- The Section 9
  statement on the TSCH break point is unchanged in substance: TSCH stays
  near 100 % HSR down to RX 0.75 and degrades at RX 0.70; with the fixed firmware, (b)
  completes all 10 handshakes at RX 0.70.

### 14.9 Seed-bootstrap confidence intervals of pooled p95 latencies

Every p95 latency in this document pools the successful handshakes of all seeds of a cell
(one p95 over the pooled set, not a mean of per-seed p95 values). Its uncertainty is now
reported as a 95 % CI from a bootstrap over seeds: the seeds of a cell are resampled with
replacement (4,000 resamples, fixed generator seed), the handshakes of the drawn seeds are
pooled, and the p95 of each resample is taken. `p95_seed_ci_all.csv` lists the pooled p95
and this CI for all 190 cells of all experiments (A, A1152, Areg, B, C, D, D2, E, F, G, H,
E47, F47, H47 and the Orchestra-only arm). In the chain experiments each seed contributes
one handshake (three in G, 15 in C's re-keying runs), so there the seed bootstrap equals a
bootstrap over handshakes; in the mesh experiments a seed contributes 4–18 successful
handshakes, which are correlated within a run, and the seed bootstrap accounts for this.

Mesh experiments (TSCH values of Phases 4.5 and 4.6 are affected by the defect, L10):

| Experiment | MAC | Scenario | System | p95 latency (s) [95 % CI] |
|---|---|---|---|---|
| F / H | CSMA | stagger | (a) / (c) / (d) | 61.1 [28.3, 98.8] / 15.4 [12.5, 35.5] / 20.0 [17.0, 25.5] |
| F / H | CSMA | storm | (a) / (c) / (d) | 65.5 [51.1, 76.4] / 41.7 [24.2, 65.4] / 71.0 [26.0, 81.6] |
| H | CSMA | storm | (d) + adm. | 166.5 [31.5, 246.3] |
| F / H (defect) | TSCH | storm | (a) / (c) / (d) | 774.3 [575.5, 875.0] / 671.1 [365.1, 704.1] / 380.8 [282.3, 488.0] |
| H (defect) | TSCH | storm | (d) + adm. | 273.6 [42.5, 811.6] |
| H47 (fixed) | TSCH | storm | (a) / (c) / (d) / (d) + adm. | 766.9 [687.4, 841.7] / 778.3 [746.6, 820.6] / 783.4 [719.5, 876.8] / 715.7 [612.7, 831.0] |

Experiment G (lossless 3-hop chain, 20 seeds, 3 handshakes per run):

| MAC | Plain PQ-Frag | Guard, no attack | Guard under attack |
|---|---|---|---|
| CSMA | 3.6 [3.5, 4.9] s | 4.4 [4.1, 5.6] s | 12.8 [11.7, 13.6] s |
| TSCH | 9.7 [9.6, 9.9] s | 11.1 [10.9, 11.3] s | 52.6 [47.4, 57.5] s |

The mesh p95 CIs are wide (e.g. CSMA storm (d) 26–82 s, TSCH (d) + admission in Phase
4.6 42–812 s): with 4–11 successful handshakes per seed, single seeds dominate the tail.
Differences between mesh p95 values are therefore not claimed anywhere in this document
unless the CIs are far apart.

### 14.10 Parallel workers and determinism

Before the re-runs, the runner's worker count was benchmarked on the same run set
(4 Experiment H TSCH mesh runs and 8 Experiment E TSCH chain runs, seed 1, fixed firmware)
with 1, 2 and 4 workers (36 runs, all completed; host: 4 cores / 8 threads).

| Workers | Mesh set: total wall time | Mesh: wall time per run | Chain set: total wall time |
|---:|---:|---:|---:|
| 1 | 832 s | 173–244 s | 73 s |
| 2 | 836 s | 356–439 s | 38 s |
| 4 | 1,059 s | 918–1,059 s | 38 s |

- **Determinism.** For all 12 runs, the handshake and network logs (all `PQCW_` lines)
  are byte-identical across 1, 2 and 4 workers and identical to the original 7-worker
  Experiment H47 runs (28 comparisons, 0 mismatches). The worker count affects only the
  wall time, never the results.
- **Throughput.** Mesh runs do not scale beyond one worker on this host (the cause was not
  investigated), and 4 workers are slower than 1; chain runs halve their wall time with
  2 workers. All Phase 4.7a runs after the
  benchmark use 2 workers.

### 14.11 Phase 4.7a run inventory (Step 2)

| Set | Runs | Handshakes | Completed |
|---|---:|---:|---:|
| Worker benchmark (`*_wb1`, `*_wb2`, `*_wb4`) | 36 | 252 | 36 |
| H47o: Experiment H on TSCH, Orchestra fix only | 40 | 760 | 40 |
| F47: Experiment F on TSCH, fixed, identity check | 3 | 57 | 3 |
| E47: Experiment E on TSCH, RX 0.75 and 0.70, fixed | 80 | 80 | 80 |
| Gdiag_all: Experiment G guarded attack, diagnosis replay | 40 | 120 | 40 |


## 15. Phase 4.7a: Orchestra Burst Mode on TSCH (Experiment I)

**Question.** Contiki-NG's TSCH can send a train of frames to one neighbour within one
scheduled cell: with `TSCH_CONF_BURST_MAX_LEN` > 0 the sender sets the IEEE 802.15.4
frame-pending bit when more frames for the same neighbour are queued, and both nodes then
stay on the same channel in the next timeslot (ASN + 1), regardless of the schedule
(`tsch-slot-operation.c`). Phase 4.7b plans temporary cells for the large PQC handshake
messages. Experiment I measures how much of the expected gain burst mode already gives on
the Orchestra schedule, and where it falls short.

### 15.1 Setup

- **Firmware.** Fixed firmware (`PQCW_FIX47=1`: Orchestra rule with PR #3355 and the
  PQ-Frag `FAILED` handling) with `PQCW_BURST` ∈ {0, 4, 8} (`TSCH_CONF_BURST_MAX_LEN`;
  0 = burst off, the Section 14 configuration). Firmware `*_p47b{0,4,8}.cooja` (chain)
  and `*_mesh47b{0,4,8}.cooja` (mesh).
- **Orchestra, unchanged for all runs.** Rules EB per time source (slotframe 397),
  receiver-based unicast per neighbour, RPL non-storing with PR #3355 (slotframe 17,
  `ORCHESTRA_CONF_UNICAST_SENDER_BASED` = 0) and default common (slotframe 31). Burst
  mode does not change the schedule; it only adds the continuation timeslots.
- **Collision counter.** `src/node/pqcw-burst-probe.c` wraps
  `tsch_packet_set_frame_pending()` (sender: a burst continues) and
  `tsch_packet_get_frame_pending()` (receiver: a burst continues) at link time
  (`-Wl,--wrap`, `third_party/` unchanged). For every continuation timeslot it checks
  whether the node has a scheduled link in that slot (ASN + 1) in the EB, unicast or
  common slotframe, and counts the overlaps per slotframe (`PQCW_BST` lines). An overlap
  means the burst slot replaces a scheduled cell of that node in that timeslot.
- **I1, chain.** (a) `baseline_sig` (1152-byte datagrams, 24 buffers), (c)
  `kem_auth_pqfrag` and (d) `full_adaptive` × BURST 0 / 4 / 8 × 1 / 3 / 5 hops ×
  RX 1.00 / 0.85 × seeds 1–10: 540 runs, all completed. All other parameters as
  Experiment A (TSCH): one handshake per run, no link-layer security, 900 s deadline.
- **I2, 20-node storm.** (c) and (d) + admission × BURST 0 / 4 / 8 × seeds 1–10: 60 runs.
  Same as Section 14.5 except the burst length and a recovery window of 600 s after the
  storm phase (300 s in Section 14.5); the storm-phase limits (1320 s; 2220 s for
  (d) + admission) are unchanged.
- **Statistics.** Latency percentiles pool the successful handshakes over all seeds; the
  95 % CI of the median and of the p95 comes from a bootstrap over seeds (in I1 one
  handshake per seed). Tests: BURST 4 and BURST 8 vs. BURST 0 in each cell, Fisher's
  exact test on HSR and Mann-Whitney U on latency, total energy and radio duty cycle, with
  Holm over all 132 I1 tests (`summary_I1_tests.csv`); with 10 runs per cell the smallest
  attainable p_Holm is 0.023.

### 15.2 Chain results (I1)

`I1_handshakes_burst.csv`, `summary_I1.csv`, `summary_I1_tests.csv`. Median latency in
seconds [seed-bootstrap 95 % CI]; HSR 100 % unless stated.

| Hops | RX | System | BURST 0 | BURST 4 | BURST 8 |
|---:|---:|---|---|---|---|
| 1 | 1.00 | (a) | 12.6 [12.5, 12.7] | 3.4 [3.3, 3.4] | 2.0 [1.9, 2.0] |
| | | (c) | 8.1 [8.1, 8.2] | 2.4 [2.3, 2.4] | 1.3 [1.3, 1.4] |
| | | (d) | 11.1 [11.0, 11.2] | 3.2 [3.2, 3.4] | 1.9 [1.8, 2.0] |
| 1 | 0.85 | (a) | 23.2 [20.3, 26.1] | 11.9 [10.0, 14.9] | 11.1 [7.8, 13.5] |
| | | (c) | 13.7 [12.6, 15.8] | 8.1 [6.6, 9.6] | 6.6 [5.6, 8.2] |
| | | (d) | 19.6 [18.0, 24.6] | 11.1 [8.8, 15.9] | 9.6 [7.4, 14.2] |
| 3 | 1.00 | (a) | 24.3 [24.2, 24.5] | **HSR 0 %** | **HSR 0 %** |
| | | (c) | 9.5 [9.5, 9.6] | 25.8 [25.3, 26.1] | 22.8 [22.5, 22.9] |
| | | (d) | 13.1 [13.0, 13.2] | 54.7 [46.7, 55.1] | 51.4 [50.4, 51.7] |
| 3 | 0.85 | (a) | 45.4 [41.1, 53.5] | 50.3 [30.2, 68.6] | 50.2 [34.6, 63.3] |
| | | (c) | 21.8 [19.5, 29.5] | 27.7 [22.0, 40.4] | 28.5 [26.1, 35.4] |
| | | (d) | 32.2 [28.9, 39.1] | 45.9 [39.2, 53.9] | 45.8 [41.0, 59.5] |
| 5 | 1.00 | (a) | 36.0 [36.0, 36.2] | **HSR 0 %** | **HSR 0 %** |
| | | (c) | 15.1 [15.1, 15.6] | 52.1 [51.3, 52.8] | 45.8 [45.3, 46.1] |
| | | (d) | 20.2 [20.2, 20.7] | 95.7 [95.0, 96.6] | 86.6 [85.7, 90.6] |
| 5 | 0.85 | (a) | 99.2 [92.1, 108.3] | 96.7 [59.0, 367.1] | 96.3 [63.3, 157.3] |
| | | (c) | 44.2 [39.1, 49.3] | 50.5 [45.4, 58.7] | 49.5 [40.0, 56.0] |
| | | (d) | 60.6 [55.3, 66.1] | 91.3 [80.8, 93.5] | 82.0 [71.6, 92.9] |

**One hop: burst mode gives most of the ideal gain.**
- Lossless: the median latency falls by 71–73 % with BURST 4 and by 83–84 % with
  BURST 8 for all three systems (p_Holm = 0.023, δ = −1.00 for all six tests). A lower
  bound for any schedule is the transmission time of the frames at one frame per 10 ms
  timeslot plus the measured cryptographic time (`lat_ideal_ms`, 0.5–0.9 s); BURST 4
  obtains 76–79 % and BURST 8 89–91 % of the gap between BURST 0 and this bound
  (`share_of_ideal_gain_pct`).
- RX 0.85: the median falls by 41–52 % (42–54 % of the ideal gain). This is significant
  for (a) and (d) (p_Holm 0.023–0.027) but not for (c) after the Holm correction
  (p_Holm 0.072 with BURST 4, 0.057 with BURST 8).
- Energy is unchanged (e.g. (c), lossless: 4.2 vs. 4.3 mJ); the radio duty cycle during
  the handshake rises (e.g. 4.5 → 10.6 / 17.8 %) because the same radio-on time is spent
  in a shorter handshake.

**Three and five hops: burst mode makes the handshake slower, and breaks (a) on a
lossless chain.**
- Lossless, (c) and (d): the median latency rises by 139–373 % (e.g. (c) at 3 hops:
  9.5 → 25.8 s with BURST 4; (d) at 5 hops: 20.2 → 95.7 s), significant in all eight
  tests (p_Holm = 0.023, δ = 1.00). The median total energy rises by 26–54 % (e.g. (c)
  at 3 hops 13.2 → 16.6 mJ), significant in all eight tests (p_Holm = 0.023).
- Lossless, (a): HSR falls from 100 % to 0 % at 3 and 5 hops with both burst lengths
  (40 of 40 runs, Fisher p_Holm = 0.0014); every handshake ends at the 900 s deadline.
- RX 0.85: no latency change of (a) or (c) is significant (p_Holm = 1.00 in all eight
  tests). (d) at 5 hops with BURST 4 is slower (60.6 → 91.3 s, p_Holm = 0.035); the other
  three (d) cells are n.s. (p_Holm 0.09–0.88). Why the lossy chains are less affected was
  not diagnosed.

### 15.3 Why burst mode fails on multi-hop chains

Four diagnosis runs (`logs/runs/I1diag`; (a) and (c), 3 hops, RX 1.00, seed 1, BURST 0
and 4, with 6LoWPAN / RPL INFO logs and uIP counters) have handshake records identical to
the corresponding I1 runs.

- **Relay queue overflow.** With BURST 4 the first relay (node 2, next to the root)
  drops outgoing datagrams because it has too few free queue buffers
  (`output: dropping packet, not enough free bufs`): 16 drops in the (a) run (needed 12–14
  buffers, free 10–11 of 24) and 15 in the (c) run (needed 3, free 1–2 of the stock 8).
  Without burst mode there are no such drops (0 and 0).
- **Cause: rate mismatch between the hops.** The root sends its message to node 2 in
  bursts (216 continuation timeslots in the (a) run). Node 2 has to forward it one hop
  further, but its own bursts are shorter (78 continuation timeslots), and 74 of the 222
  continuation timeslots in which it receives from the root replace one of its scheduled
  unicast cells. Fragments arrive faster than node 2 can forward them, so the next
  datagram no longer fits into the free buffers. Without burst mode both hops carry one
  frame per unicast cell, and the relay queue does not build up.
- **(a) fails deterministically.** RAW transport retransmits the whole message. M2
  consists of three IPv6 datagrams (1224, 1224 and 1012 bytes). In the (a) run node 2
  receives all three in each of the 8 transmissions of M2 (16 × 1224 B, 8 × 1012 B), but
  only one 1224-byte datagram per transmission reaches node 3 and the initiator (8 × 1224 B
  each); the other two are the 16 buffer drops. Because the receiver keeps the blocks it
  already has across retransmissions and still never completes M2, the same blocks are
  lost in every transmission. The initiator never sends M3, and the handshake ends at the
  deadline; all 40 lossless multi-hop (a) runs with burst mode end this way.
- **(c) and (d) recover, but slowly.** PQ-Frag requests the missing block with a NACK
  (3 NACKs and 3 rounds for M2 in the (c) run), so the handshake completes, at 25.3 s
  instead of 9.5 s.
- **Collisions with Orchestra cells.** Over all burst runs, 18–59 % of the receive-side
  continuation timeslots fall on a scheduled cell of the receiving node; 85–99 % of these
  overlaps are unicast cells, 7.6 % common-slotframe cells and 1.0 % EB cells. A burst
  thus regularly takes the place of a cell that the schedule had assigned to another
  neighbour or to broadcast traffic.

### 15.4 20-node TSCH storm results (I2)

`I2_runs.csv`, `I2_nodes.csv`, `summary_I2.csv`, `summary_I2_tests.csv`. Means over
10 runs [95 % CI: Wilson for HSR, seed bootstrap otherwise]. Storm PDR is the background
UDP PDR during the storm phase; recovery PDR covers the 600 s after the storm phase.
Holm over the 24 I2 tests (BURST 4 and 8 vs. BURST 0; Fisher on HSR, Mann-Whitney U on
the per-run metrics).

| System | BURST | HSR | Storm PDR | Recovery PDR | Parent switches / node / 100 s | TSCH leaves (storm) | Energy / node (mJ) | Storm phase (s) |
|---|---:|---|---|---|---:|---:|---|---:|
| (c) | 0 | 51.6 [44.5, 58.6] | 39.8 [34.2, 46.3] | 80.6 [69.0, 90.1] | 2.58 | 28.4 | 56.6 [44.7, 69.0] | 1010 |
| (c) | 4 | 87.9 [82.5, 91.8] | 77.5 [71.7, 82.4] | 99.7 [99.3, 100.0] | 0.89 | 3.5 | 64.8 [52.7, 77.0] | 721 |
| (c) | 8 | 100.0 [98.0, 100.0] | 88.5 [85.5, 90.8] | 99.7 [99.2, 100.0] | 0.42 | 0.6 | 46.3 [38.7, 55.0] | 595 |
| (d) + adm. | 0 | 51.1 [44.0, 58.1] | 57.2 [53.2, 61.1] | 91.1 [85.4, 96.2] | 1.93 | 35.6 | 80.7 [66.2, 94.6] | 1900 |
| (d) + adm. | 4 | 92.1 [87.4, 95.2] | 88.3 [85.9, 90.9] | 99.8 [99.6, 99.9] | 0.57 | 2.2 | 73.7 [63.0, 84.3] | 1075 |
| (d) + adm. | 8 | 93.7 [89.3, 96.4] | 93.0 [91.1, 94.6] | 100.0 [99.9, 100.0] | 0.28 | 0.9 | 54.8 [46.4, 64.2] | 925 |

- **Consistency with Section 14.** The BURST 0 cells reproduce the H47 (both fixes) arm:
  HSR 51.6 / 51.1 % and storm PDR 39.8 / 57.2 %. The recovery PDR differs from the
  Section 14 cool-down PDR (70.4 / 87.6 %) because the window is 600 s instead of 300 s.
- **Significant (p_Holm ≤ 0.017).** For both systems and both burst lengths: HSR,
  storm PDR, parent-switch rate and TSCH leaves during the storm (p_Holm 0.0013–0.017,
  |δ| 0.79–1.00). The recovery PDR of (c) rises from 80.6 % to 99.7 % (p_Holm = 0.0035).
- **Not significant after Holm.** The recovery PDR of (d) + admission (91.1 → 99.8 /
  100.0 %, p_Holm 0.19 / 0.055) and the energy per node for all four comparisons
  (p_Holm 0.13–0.77).
- **Latency.** Burst mode shortens the time to success of all handshakes, but not
  significantly the latency of the successful ones, whose population differs (Section
  15.4.1).
- **Collisions.** During the storm phase 41–45 % of the receive-side continuation
  timeslots fall on a scheduled cell of the receiving node: 39–43 % of all such
  timeslots on a unicast cell, 3.1–3.3 % on a common cell and 0.4 % on an EB cell (one
  timeslot can coincide with cells of several slotframes). On the transmit side 45–49 %
  of the continuation timeslots overlap a scheduled cell of the sender.
- **Mechanism.** The I2 runs had no queue instrumentation; the diagnosis runs of
  Section 15.4.2 measure it.

### 15.4.1 Handshake latency in the storm (I2)

`I2_handshake_times.csv`, `summary_I2_latency.csv`, `summary_I2_latency_tests.csv`
(`scripts/analyze_phase47a_i2ext.py lat`). Latency in seconds [seed-bootstrap 95 % CI].
BURST 4 and BURST 8 are tested against BURST 0 per system; Holm over all 16 tests of this
subsection.

**Successful handshakes only** (pooled over 10 seeds; test: Mann-Whitney U on the
per-seed medians):

| System | BURST | Successes | Median | p95 | p_Holm (median) |
|---|---:|---:|---|---|---:|
| (c) | 0 | 98 / 190 | 304 [231, 376] | 778 [747, 821] | — |
| (c) | 4 | 167 / 190 | 281 [211, 325] | 737 [522, 850] | 0.43 |
| (c) | 8 | 190 / 190 | 196 [171, 227] | 612 [466, 731] | 0.18 |
| (d) + adm. | 0 | 97 / 190 | 112 [75, 155] | 716 [613, 831] | — |
| (d) + adm. | 4 | 175 / 190 | 163 [124, 202] | 707 [635, 867] | 0.18 |
| (d) + adm. | 8 | 178 / 190 | 181 [138, 237] | 709 [537, 797] | 0.18 |

No difference is significant. This view is likely biased: with BURST 0 mostly the
shallow handshakes succeed. The mean depth of the successful handshakes is 1.9 with
BURST 0 and 2.8–3.0 with burst mode (all handshakes: 2.95), and sensors at depth ≥ 3
complete 19–23 % of their handshakes with BURST 0 but 83–100 % with burst mode. This
selection effect is a plausible explanation for the rise of the (d) + admission median,
not a demonstrated one: no comparison stratified by depth was made.

**All handshakes: time to success** (failures censored at the 900 s handshake deadline;
Kaplan-Meier median [seed-bootstrap 95 % CI], log-rank test). Origin "session": the
handshake start (`PQCW_START`), as for the latency above. Origin "scheduled": the
sensor's scheduled start, i.e. including admission deferrals (identical to the session
origin for (c), which defers nothing).

| System | BURST | KM median, session origin | KM median, scheduled origin | Mean deferral | p_Holm log-rank (session / scheduled) | Restricted mean to 900 s, per seed | p_Holm (seed level) |
|---|---:|---|---|---:|---|---:|---:|
| (c) | 0 | 796 [729, not reached] | = session | 0 | — | 620 | — |
| (c) | 4 | 320 [259, 407] | = session | 0 | 7.6e-15 | 379 | 0.036 |
| (c) | 8 | 196 [169, 225] | = session | 0 | 4.3e-38 | 242 | 0.0015 |
| (d) + adm. | 0 | 831 [584, not reached] | 1307 [1040, 1561] | 387 | — | 552 | — |
| (d) + adm. | 4 | 178 [132, 271] | 454 [351, 551] | 175 | 5.4e-15 / 6.0e-25 | 307 | 0.0017 |
| (d) + adm. | 8 | 189 [150, 285] | 327 [261, 391] | 89 | 1.8e-16 / 2.3e-32 | 291 | 0.0060 |

- Burst mode shortens the time to success for both systems and both burst lengths: the
  KM median falls from about 800 s to 180–320 s (session origin). With the scheduled
  origin, (d) + admission also gains because it defers less (mean deferral 387 → 175 /
  89 s): 1307 → 454 / 327 s.
- The log-rank test treats the 19 handshakes of a run as independent, so its p-values
  are optimistic. The seed-level check (restricted mean time to success up to 900 s,
  one value per seed, Mann-Whitney U) is significant for all four comparisons
  (p_Holm 0.0015–0.036).

### 15.4.2 Why burst mode helps in the storm: diagnosis (I2diag)

**Method.** (c), BURST 0 and BURST 8, seeds 1–3: 6 runs with the diagnosis firmware
(`PQCW_DIAG=1`, `PQCW_QPROBE=1`, `*_diag_mesh47qb{0,8}.cooja`). `src/node/pqcw-queue-probe.c`
wraps four TSCH queue functions at link time (`third_party/` unchanged): enqueue
attempts and `MAC_TX_QUEUE_FULL` failures per frame class, peak and 1-s sampled mean of
the global TSCH queue and of the free queue buffers, enqueue-to-done delay per class
(EB, keepalive, other unicast), every unicast transmission attempt and its result,
and time-source changes and losses. The burst probe additionally logs every burst
timeslot that replaces the node's own unicast Rx cell; these are matched offline with
the neighbours' NOACK attempts to the same node in the same ASN. Values below are storm
phase only, means per node over the 3 seeds (`I2diag_nodes.csv`, `I2diag_runs.csv`,
`summary_I2diag.csv`; `scripts/analyze_phase47a_i2ext.py diag`). With 3 seeds this is a
description of the counters, not a statistical result.

**Caveat.** The diagnosis firmware is not trajectory-identical to the I2 firmware (it
adds the periodic `PQCW_TSD` sampler and INFO logs). With BURST 8 all three runs complete
19 of 19 handshakes, as in I2; with BURST 0 they complete 10, 15 and 12 (I2: 11, 7, 11).

| Per node, storm phase | Root, B0 → B8 | Depth-1 relays, B0 → B8 | Deeper sensors, B0 → B8 |
|---|---|---|---|
| Mean TSCH queue (frames) | 1.80 → 1.62 | 1.12 → 0.78 | 0.67 → 0.47 |
| Peak TSCH queue (frames) | 8.0 → 8.0 | 7.8 → 7.6 | 7.9 → 7.4 |
| Minimum free queue buffers | 0 → 0 | 0.17 → 0.25 | 0.09 → 0.36 |
| MAC enqueue failures (`QUEUE_FULL`), unicast | 42.7 → 15.3 | 25.4 → 10.9 | 24.1 → 5.0 |
| 6LoWPAN drops ("not enough free bufs") | 0 → 0 | 42.6 → 83.3 | 13.8 → 25.6 |
| Unicast enqueue-to-done delay, mean / max (s) | 1.78 / 14.7 → 0.69 / 11.3 | 1.11 / 16.7 → 0.87 / 7.2 | 1.14 / 13.8 → 0.43 / 4.7 |
| Unicast transmissions per unicast slotframe (17 timeslots) | 0.27 → 0.52 | 0.25 → 0.27 | 0.15 → 0.18 |
| Burst continuation timeslots, tx / rx | 0 → 1578 / 877 | 0 → 568 / 562 | 0 → 360 / 254 |
| Unicast NOACK ratio (attempts without ACK) | 43.6 % → 28.5 % | 40.6 % → 41.5 % | 40.2 % → 28.0 % |
| Time-source changes / losses | — (coordinator) | 6.3 / 2.7 → 1.0 / 0.4 | 17.7 / 8.9 → 3.0 / 0.2 |
| Maximum time since last synchronisation (s) | — | 60.5 → 26.6 | 227.5 → 12.5 |
| EB enqueue-to-done delay, mean (s) | 2.01 → 2.13 | 2.05 → 1.99 | 2.04 → 2.04 |
| Keepalives completed | — | 1.3 → 0.5 | 2.7 → 0.6 |

Totals over the 3 runs: time-source changes 873 → 145 and losses 434 → 16; MAC enqueue
failures 1516 → 402; 6LoWPAN buffer drops 1132 → 2150; unicast NOACK attempts
24,652 → 15,504 of 63,182 → 48,954 attempts.

**Hypotheses.**
- *Burst mode drains the queues of the root and the depth-1 relays* — **partly holds.**
  The root sends 1.9× as many unicast frames per slotframe, the mean MAC queue and the
  MAC queue-full drops fall (root −64 %, relays −57 %), and the unicast queueing delay
  falls (root 1.78 → 0.69 s). The queues still reach their peak (the root has no free
  queue buffer at some point in every run), and the 6LoWPAN buffer drops
  ("not enough free bufs") roughly double at the relays and the deeper sensors (total
  1132 → 2150; none at the root). What is measured is fewer MAC queue-full drops and
  more 6LoWPAN buffer drops. An interpretation, not a demonstrated mechanism: the
  bottleneck appears to shift from the MAC queue to the 6LoWPAN buffers. The 6LoWPAN
  buffer drops are therefore one of the main evaluation metrics of Phase 4.7b.
- *Burst mode avoids time-source loss* — **holds in the 3-seed probe diagnosis runs.**
  Time-source losses fall from 434 to 16 and the maximum time since the last
  synchronisation of deeper sensors from 228 s to 12 s. This is a description of 3
  diagnosis runs per burst length, without a statistical test; it does not carry the
  weight of the 10-seed I2 results. It is consistent with the significantly fewer TSCH
  leaves in I2 (Section 15.4).
- *This happens through faster keepalives or EBs* — **not supported.** The EB delay is
  unchanged (about 2 s, half the 3.97 s EB slotframe), and keepalives are too rare
  during the storm (0.5–2.7 per node) to show an effect; their delay does not fall.
  The counters do not show which mechanism prevents the losses; it was not measured
  beyond the correlation with the shorter MAC queueing delay and the lower NOACK ratio.
- *Burst slots harm neighbours' unicast traffic* — **measurable, upper bound about
  5 %.** In the BURST 8 runs 174, 314 and 319 unicast NOACK attempts (3.0–7.4 % of all
  unicast NOACKs, 5.2 % pooled) occur in exactly the timeslot in which the destination's
  own unicast Rx cell was replaced by a burst slot. Some of these attempts would have
  failed anyway (channel loss, collisions); this base rate was not measured with
  BURST 0, so the share is an upper bound on the NOACKs caused by burst slots. Overall
  the unicast NOACK ratio is lower with burst mode at the root and the deeper sensors and
  unchanged at the depth-1 relays (41 % vs. 42 %).

**BURST 8 as the Phase 4.7b baseline.** In the 20-node storm (10 seeds) BURST 8 raises
HSR from about 51 % to 94–100 % and shortens the time to success from about 800 s to
about 190 s (KM median). For energy per node, no statistically significant difference
from BURST 0 was found (p_Holm = 0.13–0.64; Section 15.4, `summary_I2_tests.csv`:
(c) 56.6 → 46.3 mJ, (d) + admission 80.7 → 54.8 mJ). In the 3-seed probe diagnosis runs time-source losses
nearly disappear (434 → 16). A temporary-cell scheme therefore has to be compared with
BURST 8, not with BURST 0. Its harm to neighbouring unicast cells is measurable: at most
about 5 % of the unicast NOACKs in the diagnosis runs fall on a receiver whose Rx cell
was taken by a burst slot (an upper bound, see above), and 39–43 % of the burst
timeslots coincide with scheduled unicast cells. This harm does not show in the
network-level results, where the NOACK ratio and the MAC queueing delay are lower with
burst mode, but a temporary-cell scheme that reserves dedicated cells avoids it by
design. Phase 4.7b should report the 6LoWPAN buffer drops at the relays as a main
metric, since burst mode doubles them in the diagnosis runs.

### 15.5 How much of the expected temporary-cell gain does burst mode already give?

- **One hop: most of it.** BURST 8 removes 89–91 % of the latency gap to the
  one-frame-per-timeslot bound on a lossless link, and BURST 4 / 8 remove 42–54 % at
  RX 0.85, without extra energy. A temporary
  cell scheme can add at most the remaining 9–11 % (lossless) on one hop.
- **Multi-hop chain: none; it is worse than no burst.** On a lossless chain burst mode
  raises the latency by 139–373 % and energy by 26–54 % for (c) and (d) and prevents
  every (a) handshake (HSR 0 %). The cause is that each hop bursts independently: the
  relay receives faster than it can forward (216 vs. 78 continuation timeslots) and
  overflows its queue buffers. On RX 0.85 no significant change remains, except a slower
  (d) at 5 hops with BURST 4.
- **20-node storm: a large network-level gain.** BURST 8 raises HSR from about 51 % to
  94–100 % and the storm PDR by 36–49 percentage points, almost removes TSCH leaves, and
  shortens the time to success (KM median about 800 s → 190 s); time-source losses
  nearly disappear in the 3-seed probe diagnosis runs. The latency of the successful
  handshakes alone is not significantly reduced (a likely biased comparison, Section
  15.4.1). 41–45 % of the burst timeslots replace a scheduled Orchestra cell; at most
  about 5 % of the unicast NOACKs fall on such a replaced Rx cell, and the 6LoWPAN buffer
  drops at the relays double (Section 15.4.2).
- **Implications for Phase 4.7b.** (1) BURST 8 (not BURST 0) is the baseline a
  temporary-cell scheme has to beat in the mesh storm. (2) A temporary-cell scheme has to
  reserve cells hop by hop along the whole path, with the relay's forwarding capacity
  matched to its receive rate; otherwise it repeats the multi-hop failure of burst mode.
  (3) It should not take over other neighbours' unicast cells, which burst mode does in
  39–43 % of its continuation timeslots in the storm.

### 15.6 Phase 4.7a run inventory (Step 3)

| Set | Runs | Handshakes | Completed |
|---|---:|---:|---:|
| I1: chain, 3 systems × BURST 0 / 4 / 8 × 1 / 3 / 5 hops × RX 1.00 / 0.85 × 10 seeds | 540 | 540 | 540 |
| I1diag: chain diagnosis, (a) and (c), 3 hops, RX 1.00, BURST 0 / 4, seed 1 | 4 | 4 | 4 |
| I2: 20-node TSCH storm, 2 systems × BURST 0 / 4 / 8 × 10 seeds | 60 | 1,140 | 60 |
| I2diag: 20-node TSCH storm diagnosis, (c), BURST 0 / 8, seeds 1–3, queue / transmission probe | 6 | 114 | 6 |

I1 took 33 min of wall time with 2 workers. I2 was stopped once after 6 runs and
resumed (the runner skips completed runs; the two interrupted runs were deleted and
re-run from the start); the resumed part took 3.5 h. I2diag took 20 min with 2 workers.

## 16. Phase 4.7b: Ephemeral TSCH Cells (Experiment J3)

Full write-up: [PHASE4_7B_CLOSEOUT.md](PHASE4_7B_CLOSEOUT.md). Firmware `a3de7ab`,
300/300 runs (240 chain: 3 / 5 hops × RX 1.00 / 0.85 × (c), (d) × BURST 0 / BURST 8 /
ephemeral cells × 10 seeds; 60 storm: (c), (d) + admission × the same three modes ×
10 seeds). Tables: `experiments/results/phase4_7b/summary_J3_*.csv`.

- Chain: HSR 100 % in all 24 cells. Ephemeral cells vs. BURST 8: log-rank Holm
  p < 0.05 in all eight cells. Ephemeral cells vs. BURST 0: faster in (c) 3 hops
  RX 1.00, slower in (d) 5 hops RX 1.00 (43.4 s vs. 20.2 s median, Holm p = 0.0003
  log-rank), no significant difference in the other cells.
- Storm: ephemeral cells vs. BURST 0, Holm p = 1.0 in all 22 tests; BURST 8 above
  ephemeral cells in HSR, PDR and TSCH stability.

### 16.1 BURST 8 vs. BURST 0 (Phase 4.8a)

The J3 Holm families contained only the ephemeral-cell contrasts. BURST 8 vs.
BURST 0 was tested afterwards on the same J3 tables, with the same methods, in
three separate Holm families (chain 48, storm network 14, storm latency 8 tests;
`scripts/analyze_phase48a.py`, `experiments/results/phase4_8/J3_b8_vs_b0_tests.csv`;
the ephemeral-cell families are unchanged). The comparison was not pre-specified.

| Topology | Result (Holm-adjusted p) |
|---|---|
| Chain, RX 1.00 (4 cells) | BURST 8 slower: latency MWU 0.0080, log-rank ≤ 0.0002, RMST 0.0080 in every cell (median 2.4×–4.3× the BURST 0 value) |
| Chain, RX 0.85 | (d) 5 hops: BURST 8 slower (latency 0.033, log-rank 0.0115); (c) 3 hops, (c) 5 hops, (d) 3 hops: no significant difference (latency 0.29–1.0) |
| Chain, HSR | 100 % in all cells (Holm p = 1.0) |
| Storm, (c) | BURST 8 higher HSR (100 % vs. 54.2 %, 0.0009), storm PDR (89.2 % vs. 45.2 %, 0.0020), recovery PDR (0.0034); fewer TSCH leaves (storm 0.0017, recovery 0.0105); RMST 0.0007, log-rank < 0.0001 |
| Storm, (d) + admission | BURST 8 higher HSR (92.6 % vs. 54.7 %, 0.0020), storm PDR (94.2 % vs. 56.7 %, 0.0020); fewer TSCH leaves during the storm (0.0017); recovery PDR 0.054, recovery TSCH leaves 0.336; RMST 0.0013, log-rank < 0.0001 |
| Storm, energy per node | no significant difference (0.063 (c), 0.336 (d)) |

### 16.2 Firmware Compatibility Note and Known Limitation for Phase 4.8b (K1)

Two node fixes were introduced in `src/node/pqc-node.c` during Phase 4.8b smoke testing
(`ba2522b`, `51b5251`, scoped in the subsequent K1-prep commit): (i) `is_init_msg()` adds
`PQCW_T_CLS_INIT` (8) and `PQCW_T_HYB_INIT` (11) to the responder's INIT check alongside
`PQCW_T_KA_INIT` (1) and `PQCW_T_SIG_INIT` (5); (ii) in `frames_per_block()`, RAW mode uses
`min(S->tx.len, S->tx.block_payload)` **only** for `PQCW_CFG_PROTO == PQCW_PROTO_CLASSICAL`,
while PQC RAW systems (`(a)`, `(b)`) keep the full-datagram `S->tx.block_payload` formula.

- **`(c) kem_auth_pqfrag` (and `(d)`):** **unchanged** vs. J3 (`a3de7ab`).
  `PQCW_CFG_SELECTIVE == 1` returns `k_span` before the RAW branch in `frames_per_block()`,
  and `(c)` only sends `PQCW_T_KA_INIT`.
- **`(a) baseline_sig`:** **unchanged** vs. Phases 4.5–4.7a (`A1152`, `H47`, `I1`; J3 did
  not include `(a)`).
- **Known limitation (RAW M1 RTO sensitivity and classical/PQC RTO rule difference):**
  During smoke testing, changing `frames_per_block()` for `(a)`'s M1 (`825 B < 1146 B`)
  from 14 to 10 frames shortened `(a)`'s M1 RTO (`RTO_BASE + 14·FRAME_MS` → `RTO_BASE +
  10·FRAME_MS`) and reduced `(a)`'s seed-1 20-node TSCH B8 storm HSR from **16/19
  (84.2 %)** on `d00b420` to **8/19 (42.1 %)** on `51b5251`. `(a)`'s storm HSR is therefore
  sensitive to the M1 RTO. In K1, `(a)` runs with the prior-phase full-datagram RTO rule
  (`S->tx.block_payload`) for comparability with Phases 4.5–4.7a, whereas `classical` RAW
  messages compute the queue gate and RTO from the actual message length
  (`min(S->tx.len, S->tx.block_payload)`) so they can transmit under stock
  `QUEUEBUF_CONF_NUM = 8`.

## 17. Phase 4.8b: Classical and Hybrid Baselines (Experiment K1)

### 17.1 Setup, Run Inventory, and Statistical Design

- **Systems compared (4):** `classical` (X25519 + Ed25519 SIGMA-I, 277 B total, `PQF_MODE_RAW`,
  Monocypher 4.0.3), `hybrid` (X25519 + ML-KEM-512 within KEM-Auth, 3,253 B total,
  PQ-Frag fixed `k = 2`), `(c) kem_auth_pqfrag` (ML-KEM-512, 3,189 B total, PQ-Frag fixed
  `k = 2`), and `(a) baseline_sig` (ML-KEM-512 + ML-DSA-44 SIGMA-I, 5,863 B total,
  `PQF_MODE_RAW`, 1,152 B datagrams). Design and wire layout: [ARCHITECTURE.md](ARCHITECTURE.md)
  Section 1.7.
- **Firmware and verification:** firmware commit `abc0804` (12/12 Cooja images built with
  0 compiler warnings; `make -C tests run` passes with 0 warnings under
  `-Wall -Wextra -Wpedantic -Werror`, including RFC 7748 X25519, RFC 8032 Ed25519, and
  100-vector ML-KEM-512 NIST KAT).
- **Run inventory:** 520/520 Cooja runs completed (0 failures; 161.4 min wall time with 2
  workers; `scripts/run_k1.py`, `scripts/analyze_k1.py`):
  - **Chain (480 runs):** 1 / 3 / 5 hops × RX 1.00 / 0.85 × CSMA and TSCH B0 × 4 systems ×
    10 seeds (`experiments/results/phase4_8/K1_chain_runs.csv`, `summary_K1_chain.csv`,
    `summary_K1_chain_tests.csv`).
  - **Storm (40 runs, 760 handshakes):** 20-node RPL mesh, TSCH B8, RX 0.90, 600 s
    cool-down × 4 systems × 10 seeds = 190 handshakes/system
    (`experiments/results/phase4_8/K1_storm_runs.csv`, `K1_storm_handshakes.csv`,
    `summary_K1_storm.csv`, `summary_K1_storm_tests.csv`).
- **Cortex-M4 footprint** (`experiments/results/phase4_8/m4_phase48b_systems.csv`,
  `arm-none-eabi-gcc 13.2.1 -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -Os -fstack-usage`):
  compiled C (`-Os`, locally measured) Flash / static RAM / peak stack: `classical`
  38,959 / 14,784 / 2,112 B; `hybrid` 34,163 / 20,870 / 10,288 B; `(c)` 28,309 / 20,806 /
  10,200 B; `(a)` 35,169 / 26,024 / 52,280 B. With quoted `pqm4 m4fstack` `.text`/stack
  substitutions (not compiled locally): `hybrid` 43,973 / 20,870 / 2,764 B; `(c)`
  38,119 / 20,806 / 2,676 B; `(a)` 62,115 / 26,024 / 5,500 B.
- **Pre-specified contrasts (4):** `hybrid` vs. `classical`, `hybrid` vs. `(c)`,
  `classical` vs. `(a)`, and `(c)` vs. `(a)`.
- **Holm-Bonferroni families (4):**
  1. `chain_csma` (**120 valid tests**): 3 hops × 2 PRR × 4 contrasts × 5 valid metrics
     (`hsr` Fisher + Wilson 95 % CI, `lat_ms` MWU, `e_total_net_mj` MWU,
     `km_median_session_ms` log-rank @ 300 s, `rmst_session_ms` seed MWU @ 300 s). The 24
     `e_total_with_listen_net_mj` tests are marked `valid = False` and excluded from
     `chain_csma` Holm (see CSMA `E_listen` note below); original 144-test Holm values are
     preserved in `p_holm_all144`.
  2. `chain_tsch_b0` (**144 valid tests**): the same 5 metrics plus valid
     `e_total_with_listen_net_mj` (censored @ 900 s; `p_holm == p_holm_all144`).
  3. `storm_net` (**32 tests**): 4 contrasts × 8 per-run MWU metrics (`hsr_pct` pooled
     Wilson 95 % CI, `pdr_storm`, `pdr_cool`, `psw_rate`, `tsch_leave_storm`,
     `tsch_leave_cool`, `e_per_node_net_mj`, `e_per_node_with_listen_net_mj`; `n = 10`
     runs/system).
  4. `storm_latency` (**12 tests**): 4 contrasts × 3 latency/survival metrics (`n = 190`
     handshakes / 10 seeds per system):
     - **Primary latency measure:** seed-level RMST up to 900 s (`rmst_session_ms`,
       `mwu_seed`, `n = 10` seeds/system), matching Phase 4.7a (Section 15.4.1).
     - **Secondary:** median latency of successful handshakes only (`lat_med_successful_ms`,
       `mwu_seed_median` + seed-bootstrap 95 % CI; conditional on success and subject to
       selection bias when HSR < 100 %).
     - **Supportive only:** handshake-level log-rank (`km_median_session_ms`, censored @
       900 s) treats the 19 handshakes within a run as independent and ignores within-seed
       dependence, so its p-values are supportive rather than primary.
- **Why CSMA `e_listen_net_mj = 0` and CSMA `e_total_with_listen_net_mj` is invalid
  (verified from Contiki-NG code):**
  `csma.c:init()` (`third_party/contiki-ng/os/net/mac/csma/csma.c:186`) calls `on()` →
  `NETSTACK_RADIO.on()` (`csma.c:142`) once at boot and never calls `off()`. In
  `cooja-radio.c` (`third_party/contiki-ng/arch/platform/cooja/dev/cooja-radio.c:170,250,283`),
  `radio_on()` turns on `ENERGEST_TYPE_LISTEN`, and `radio_transmit()` switches
  `ENERGEST_SWITCH(ENERGEST_TYPE_LISTEN, ENERGEST_TYPE_TRANSMIT)` before TX and switches
  back after TX. Thus `Δe_tx_us + Δe_listen_us = Δt` at every node (measured `duty_pct` =
  99.90–100.00 % across all 240/240 CSMA runs). Because TX airtime during the handshake
  exceeds the idle warm-up TX rate, `Δe_listen_us` during the handshake is lower than the
  warm-up baseline rate, and `net_cost()` (`scripts/run_experiments.py:826`) clamps
  `max(0.0, delta - bg)` to `0.0` in all 240/240 CSMA runs. Because
  `e_total_with_listen_net_mj = e_radio_tx_mj + e_listen_net_mj + e_crypto_mj` replaces
  `e_radio_rx_mj` with `e_listen_net_mj`, on CSMA it omits `e_radio_rx_mj` completely
  (`E_tot+L < E_tot`). It is therefore marked invalid in `summary_K1_chain.csv` and
  excluded from `chain_csma` Holm.

### 17.2 Chain Results (480 Runs, 10 Seeds/Cell)

HSR is **100.0 % (10/10, Wilson 95 % CI 72.25–100.0 %)** in all 48 cells (all Fisher
`p = 1.0`, `p_holm = 1.0`). `E_crypto*` is the quoted Cortex-M4 assembly lower bound
(`classical` 1.1174 mJ, `hybrid` 1.0141 mJ, `(c)` 0.4471 mJ, `(a)` 1.8664 mJ).

**CSMA** (`summary_K1_chain.csv`; `E_tot+L` invalid on CSMA and omitted):

| Hops | PRR | System | Median lat. (ms) [95 % CI] | p95 (ms) | RMST (ms) | TX B (med) | TX frames (med) | E_radio (mJ) | E_crypto* (mJ) | E_tot (mJ) |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1.00 | `classical` | 235.0 [204.0, 282.5] | 323.8 | 245.6 | 584.4 | 8.0 | 0.7976 | 1.1174 | 1.9150 |
| 1 | 1.00 | `hybrid` | 1384.0 [1330.0, 1456.5] | 1492.0 | 1387.5 | 5062.8 | 49.7 | 5.7220 | 1.0141 | 6.7362 |
| 1 | 1.00 | `(c)` | 1343.5 [1287.0, 1424.5] | 1460.0 | 1345.9 | 4999.7 | 49.7 | 5.6654 | 0.4471 | 6.1125 |
| 1 | 1.00 | `(a)` | 2213.0 [2117.5, 2290.0] | 2319.9 | 2207.0 | 8614.9 | 75.6 | 7.6338 | 1.8664 | 9.5002 |
| 1 | 0.85 | `classical` | 278.0 [252.0, 290.0] | 307.0 | 274.8 | 583.8 | 7.9 | 0.8640 | 1.1174 | 1.9814 |
| 1 | 0.85 | `hybrid` | 1866.0 [1720.0, 1935.0] | 1994.1 | 1832.6 | 5054.2 | 49.6 | 7.0648 | 1.0141 | 8.0789 |
| 1 | 0.85 | `(c)` | 1830.0 [1689.0, 1897.0] | 1969.2 | 1795.2 | 4990.9 | 49.6 | 7.0006 | 0.4471 | 7.4476 |
| 1 | 0.85 | `(a)` | 2909.0 [2676.0, 2993.0] | 3143.9 | 2866.4 | 8601.7 | 75.4 | 9.7691 | 1.8664 | 11.6354 |
| 3 | 1.00 | `classical` | 605.0 [563.0, 675.0] | 692.1 | 612.7 | 2051.4 | 23.8 | 2.6640 | 1.1174 | 3.7814 |
| 3 | 1.00 | `hybrid` | 3341.0 [3074.0, 4583.0] | 4624.2 | 3686.7 | 17631.4 | 161.9 | 20.9470 | 1.0141 | 21.9612 |
| 3 | 1.00 | `(c)` | 3323.5 [3091.0, 3462.0] | 3495.1 | 3275.9 | 17421.2 | 159.7 | 21.4546 | 0.4471 | 21.9018 |
| 3 | 1.00 | `(a)` | 5213.0 [5150.0, 6635.0] | 12446.9 | 6574.2 | 26430.6 | 229.8 | 25.1101 | 1.8664 | 26.9764 |
| 3 | 0.85 | `classical` | 755.0 [725.0, 826.0] | 906.5 | 781.0 | 2013.0 | 23.2 | 3.3830 | 1.1174 | 4.5004 |
| 3 | 0.85 | `hybrid` | 4674.5 [4282.5, 5510.0] | 5610.4 | 4793.6 | 17524.8 | 160.2 | 27.7240 | 1.0141 | 28.7382 |
| 3 | 0.85 | `(c)` | 4461.0 [4110.0, 4756.0] | 4960.3 | 4461.2 | 17605.0 | 161.6 | 27.8909 | 0.4471 | 28.3380 |
| 3 | 0.85 | `(a)` | 7119.0 [6898.0, 8839.0] | 10538.2 | 7714.6 | 26440.1 | 229.8 | 32.6029 | 1.8664 | 34.4693 |
| 5 | 1.00 | `classical` | 1103.5 [1059.0, 1128.0] | 1160.0 | 1097.4 | 3813.4 | 43.7 | 4.8271 | 1.1174 | 5.9445 |
| 5 | 1.00 | `hybrid` | 7572.0 [6589.0, 8065.0] | 9223.9 | 7519.2 | 33638.0 | 334.6 | 41.5094 | 1.0141 | 42.5236 |
| 5 | 1.00 | `(c)` | 6784.5 [5406.0, 7455.0] | 7522.4 | 6499.0 | 32948.1 | 326.3 | 41.0736 | 0.4471 | 41.5207 |
| 5 | 1.00 | `(a)` | 10920.5 [9675.5, 11407.0] | 14195.1 | 11010.2 | 68834.1 | 591.3 | 74.3468 | 1.8664 | 76.2131 |
| 5 | 0.85 | `classical` | 1300.5 [1230.5, 1520.0] | 1554.3 | 1351.6 | 3803.4 | 43.6 | 6.2286 | 1.1174 | 7.3460 |
| 5 | 0.85 | `hybrid` | 8796.0 [7556.0, 10369.0] | 10932.7 | 9014.9 | 34013.7 | 339.0 | 57.0615 | 1.0141 | 58.0756 |
| 5 | 0.85 | `(c)` | 8195.5 [7324.5, 9690.0] | 9987.7 | 8453.1 | 32721.2 | 322.3 | 54.9837 | 0.4471 | 55.4308 |
| 5 | 0.85 | `(a)` | 14865.0 [13683.0, 16022.5] | 17887.6 | 15118.9 | 72564.7 | 622.4 | 99.8134 | 1.8664 | 101.6800 |

**TSCH B0** (`summary_K1_chain.csv`; both `E_tot` and `E_tot+L` valid):

| Hops | PRR | System | Median lat. (ms) [95 % CI] | p95 (ms) | RMST (ms) | TX B (med) | TX frames (med) | E_radio (mJ) | E_listen (mJ) | E_crypto* (mJ) | E_tot (mJ) | E_tot+L (mJ) |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1.00 | `classical` | 991.0 [956.5, 1029.0] | 1041.2 | 990.8 | 576.2 | 7.9 | 0.4950 | 0.1457 | 1.1174 | 1.6124 | 1.5888 |
| 1 | 1.00 | `hybrid` | 8131.0 [8096.5, 8178.5] | 8361.8 | 8164.8 | 4986.9 | 48.9 | 3.8110 | 1.3966 | 1.0141 | 4.8252 | 5.0977 |
| 1 | 1.00 | `(c)` | 8131.0 [8096.5, 8173.0] | 8361.8 | 8164.8 | 4922.9 | 48.9 | 3.7532 | 1.3684 | 0.4471 | 4.2004 | 4.4729 |
| 1 | 1.00 | `(a)` | 12571.0 [12489.0, 12736.5] | 12884.0 | 12601.8 | 8565.8 | 75.0 | 4.7989 | 2.5220 | 1.8664 | 6.6653 | 8.9160 |
| 1 | 0.85 | `classical` | 1288.5 [964.0, 1593.5] | 2430.7 | 1420.8 | 575.0 | 7.8 | 0.5392 | 0.1870 | 1.1174 | 1.6566 | 1.6670 |
| 1 | 0.85 | `hybrid` | 13663.0 [12771.0, 15836.5] | 17970.8 | 14306.8 | 4971.0 | 48.4 | 4.5401 | 1.7457 | 1.0141 | 5.5542 | 6.1394 |
| 1 | 0.85 | `(c)` | 13663.0 [12636.5, 15536.0] | 17970.8 | 14306.8 | 4907.0 | 48.4 | 4.4750 | 1.7104 | 0.4471 | 4.9221 | 5.5002 |
| 1 | 0.85 | `(a)` | 23246.0 [20336.0, 26069.0] | 28996.2 | 23520.8 | 8469.0 | 74.0 | 6.1167 | 3.2142 | 1.8664 | 7.9831 | 10.9562 |
| 3 | 1.00 | `classical` | 2360.0 [2299.5, 2427.0] | 2473.8 | 2365.8 | 2025.1 | 23.6 | 1.7683 | 0.6102 | 1.1174 | 2.8857 | 2.8711 |
| 3 | 1.00 | `hybrid` | 9538.0 [9455.0, 9593.0] | 9798.4 | 9556.8 | 16578.4 | 149.8 | 12.8907 | 4.8684 | 1.0141 | 13.9048 | 14.7240 |
| 3 | 1.00 | `(c)` | 9538.0 [9455.0, 9602.5] | 9798.4 | 9556.8 | 16356.4 | 148.8 | 12.7359 | 4.7864 | 0.4471 | 13.1830 | 13.9648 |
| 3 | 1.00 | `(a)` | 24328.0 [24229.5, 24527.0] | 24840.1 | 24397.8 | 26369.5 | 229.1 | 14.7949 | 7.9591 | 1.8664 | 16.6613 | 23.8062 |
| 3 | 0.85 | `classical` | 4104.5 [3424.0, 5792.5] | 6800.2 | 4567.8 | 1977.0 | 22.8 | 2.1211 | 0.6921 | 1.1174 | 3.2385 | 3.3106 |
| 3 | 0.85 | `hybrid` | 27730.5 [21151.0, 32142.5] | 34045.8 | 27024.8 | 17124.1 | 155.4 | 16.6818 | 6.2650 | 1.0141 | 17.6960 | 20.1932 |
| 3 | 0.85 | `(c)` | 21782.0 [19493.0, 29475.0] | 34855.5 | 24321.8 | 16482.5 | 150.0 | 16.1195 | 6.1051 | 0.4471 | 16.5666 | 18.5879 |
| 3 | 0.85 | `(a)` | 45415.0 [41105.0, 53526.0] | 56154.2 | 46812.8 | 26066.1 | 226.0 | 19.9482 | 9.8696 | 1.8664 | 21.8146 | 30.9286 |
| 5 | 1.00 | `classical` | 4425.0 [4398.5, 4448.5] | 4525.4 | 4434.8 | 3837.1 | 44.0 | 3.1939 | 1.0035 | 1.1174 | 4.3112 | 4.1711 |
| 5 | 1.00 | `hybrid` | 15314.0 [15278.5, 15729.5] | 16204.3 | 15535.8 | 31183.6 | 309.6 | 22.3479 | 8.5774 | 1.0141 | 23.3620 | 26.3476 |
| 5 | 1.00 | `(c)` | 15144.0 [15112.5, 15559.5] | 15847.4 | 15331.8 | 30627.0 | 301.8 | 22.2170 | 8.4851 | 0.4471 | 22.6640 | 25.3543 |
| 5 | 1.00 | `(a)` | 36029.0 [35952.5, 36208.5] | 36385.2 | 36071.8 | 44421.4 | 381.7 | 25.1901 | 13.2614 | 1.8664 | 27.0564 | 38.4227 |
| 5 | 0.85 | `classical` | 9238.0 [7501.0, 12269.0] | 13865.9 | 9846.8 | 4138.1 | 46.4 | 4.7386 | 1.7280 | 1.1174 | 5.8560 | 6.5540 |
| 5 | 0.85 | `hybrid` | 40153.0 [33609.0, 50062.3] | 63355.7 | 43489.8 | 32972.4 | 327.2 | 30.1515 | 11.9428 | 1.0141 | 31.1656 | 37.1300 |
| 5 | 0.85 | `(c)` | 44236.5 [39064.5, 48698.0] | 56876.9 | 44526.8 | 34667.6 | 343.8 | 31.1112 | 12.3630 | 0.4471 | 31.5583 | 38.0423 |
| 5 | 0.85 | `(a)` | 99175.0 [92058.0, 108328.0] | 138893.0 | 102480.0 | 61548.0 | 524.4 | 48.2059 | 24.4245 | 1.8664 | 50.0723 | 72.7608 |

### 17.3 20-Node TSCH B8 Storm Results (40 Runs, 190 Handshakes/System)

`summary_K1_storm.csv` (RX 0.90, 600 s cool-down, 10 seeds/system).

| System | HSR % [Wilson 95 % CI] (OK/N) | RMST @ 900 s (ms) *(primary)* | Med. lat. succ. (ms) [95 % CI] *(sec.)* | p95 succ. (ms) [95 % CI] | KM med. (ms) [95 % CI] *(supp.)* | PDR storm / cool (%) | `psw_rate` | TSCH leaves storm / cool | TX B (mean) | TX frames (mean) | E/node net (mJ) | E/node +listen (mJ) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `classical` | 100.00 [98.02, 100.00] (190/190) | 22,753 | 9,589 [6,363, 14,797] | 99,125 [73,844, 113,000] | 9,520 [6,363, 14,797] | 99.24 / 99.89 | 0.0356 | 0.0 / 0.0 | 51,871 | 585.4 | 3.99 | 4.55 |
| `hybrid` | 97.37 [93.99, 98.87] (185/190) | 304,766 | 267,578 [248,583, 313,447] | 679,912 [500,370, 830,278] | 271,617 [250,088, 319,441] | 89.66 / 99.76 | 0.2337 | 0.4 / 0.2 | 1,047,320 | 10,218.0 | 51.73 | 76.79 |
| `(c)` | 100.00 [98.02, 100.00] (190/190) | 241,575 | 196,101 [169,627, 225,908] | 612,410 [454,904, 716,606] | 195,800 [165,153, 224,997] | 88.46 / 99.70 | 0.2673 | 0.6 / 0.2 | 940,219 | 9,157.4 | 46.32 | 70.91 |
| `(a)` | 83.16 [77.19, 87.81] (158/190) | 510,339 | 425,268 [375,337, 507,246] | 786,211 [747,793, 829,214] | 487,163 [420,938, 613,639] | 95.68 / 99.74 | 0.2556 | 0.8 / 0.0 | 1,876,210 | 16,261.0 | 72.86 | 142.63 |

Network-total storm energy means (`E_radio` / `E_listen` / `E_crypto*`, mJ): `classical`
58.53 / 26.64 / 21.27; `hybrid` 1008.68 / 741.22 / 25.85; `(c)` 915.63 / 717.92 / 10.72;
`(a)` 1412.45 / 1507.87 / 44.72.

### 17.4 Pairwise Contrasts (Holm-Adjusted)

Full tables: `summary_K1_chain_tests.csv` (`chain_csma` = 120 valid tests; `chain_tsch_b0`
= 144 valid tests) and `summary_K1_storm_tests.csv` (`storm_net` = 32 tests;
`storm_latency` = 12 tests).

#### 17.4.1 `hybrid` vs. `classical`

- **Chain CSMA (6 cells):** HSR 100 % vs. 100 % (`p_holm = 1.0`). In all 6/6 cells,
  `hybrid` has higher latency (5.5×–6.9× median: 1,384–8,796 ms vs. 235–1,301 ms), higher
  RMST, and higher `E_tot` (3.5×–7.9×: 6.74–58.08 mJ vs. 1.92–7.35 mJ): `lat_ms`, `E_tot`,
  `rmst` all `p_holm = 0.0185`, `δ = +1.00`; log-rank `p_holm = 0.000356`.
- **Chain TSCH B0 (6 cells):** HSR 100 % vs. 100 % (`p_holm = 1.0`). In all 6/6 cells,
  `hybrid` has higher latency (3.5×–10.6× median: 8,131–40,153 ms vs. 991–9,238 ms),
  higher `E_tot` (3.0×–5.5×: 4.83–31.17 mJ vs. 1.61–5.86 mJ), and higher `E_tot+L`
  (3.2×–6.3×: 5.10–37.13 mJ vs. 1.59–6.55 mJ): `lat_ms`, `E_tot`, `E_tot+L`, `rmst` all
  `p_holm = 0.0228`, `δ = +1.00`; log-rank `p_holm = 0.000427` (5/6 cells) and `0.000449`
  (h5 p100).
- **Storm (20-node TSCH B8):**
  - Network (`storm_net`): HSR 97.37 % (185/190) vs. 100.00 % (190/190), `p = 0.168`,
    `p_holm = 1.0`, `δ = −0.20`; storm PDR 89.66 % vs. 99.24 %, `p_holm = 0.00422`,
    `δ = −1.00`; cool-down PDR 99.76 % vs. 99.89 %, `p_holm = 1.0`; `psw_rate` 0.2337 vs.
    0.0356, `p_holm = 0.00596`, `δ = +0.98`; TSCH leaves storm 0.4 vs. 0.0 (`p_holm = 1.0`),
    cool 0.2 vs. 0.0 (`p_holm = 1.0`); E/node net 51.73 vs. 3.99 mJ (`p_holm = 0.00566`,
    `δ = +1.00`); E/node +listen 76.79 vs. 4.55 mJ (`p_holm = 0.00566`, `δ = +1.00`).
  - Latency (`storm_latency`): **primary seed RMST** 304,766 vs. 22,753 ms
    (`p_holm = 0.00164`, `δ = +1.00`); secondary successful-only median 267,578 vs.
    9,589 ms (`p_holm = 0.00164`, `δ = +1.00`); supportive log-rank KM median 271,617 vs.
    9,520 ms (`p_holm = 8.89e-71`).

#### 17.4.2 `hybrid` vs. `(c) kem_auth_pqfrag`

- **Chain CSMA (6 cells):** HSR 100 % vs. 100 % (`p_holm = 1.0`). No latency, RMST, or
  log-rank difference is significant in any cell (`lat_ms` and `rmst` `p_holm = 1.0` in
  6/6 cells; log-rank `p_holm = 0.948` at h5 p100 and `1.0` in 5/6 cells). `E_tot` is
  higher for `hybrid` at 1 hop (`p100`: 6.74 vs. 6.11 mJ, `p_holm = 0.0185`, `δ = +1.00`;
  `p85`: 8.08 vs. 7.45 mJ, `p_holm = 0.0274`, `δ = +0.92`) and not significant at 3 or 5
  hops (`p_holm = 1.0`, `δ = +0.22` to `+0.46`).
- **Chain TSCH B0 (6 cells):** HSR 100 % vs. 100 % (`p_holm = 1.0`). No latency, RMST, or
  log-rank difference is significant in any cell (`p_holm = 1.0` in 6/6 cells; identical
  medians at h1 p100, h1 p85, and h3 p100). `E_tot` is higher for `hybrid` at h1 p100
  (4.83 vs. 4.20 mJ), h1 p85 (5.55 vs. 4.92 mJ), h3 p100 (13.90 vs. 13.18 mJ), and h5 p100
  (23.36 vs. 22.66 mJ; all four `p_holm = 0.0228`, `δ = +1.00`), and not significant at
  h3 p85 (`p_holm = 1.0`, `δ = +0.60`) or h5 p85 (`p_holm = 1.0`, `δ = +0.14`). `E_tot+L`
  is significant at h1 p100, h3 p100, and h5 p100 (`p_holm = 0.0228`, `δ = +1.00`) and not
  significant at h1 p85 (`p_holm = 0.0618`, `δ = +0.86`), h3 p85 (`p_holm = 1.0`), or
  h5 p85 (`p_holm = 1.0`).
- **Storm (20-node TSCH B8):**
  - Network (`storm_net`): none of the 8 metrics is significant (`p_holm = 1.0` for all 8):
    HSR 97.37 % (185/190) vs. 100.00 % (190/190) (`p = 0.168`, `δ = −0.20`), storm PDR
    89.66 % vs. 88.46 % (`p = 0.678`, `δ = +0.12`), cool PDR 99.76 % vs. 99.70 %
    (`p = 0.834`), `psw_rate` 0.2337 vs. 0.2673 (`p = 0.678`), TSCH leaves storm 0.4 vs.
    0.6 (`p = 0.842`), cool 0.2 vs. 0.2 (`p = 1.0`), E/node net 51.73 vs. 46.32 mJ
    (`p = 0.427`, `δ = +0.22`), E/node +listen 76.79 vs. 70.91 mJ (`p = 0.307`, `δ = +0.28`).
  - Latency (`storm_latency`): **primary seed RMST** 304,766 vs. 241,575 ms is **not
    significant** (`p = 0.186`, `p_holm = 0.186`, `δ = +0.36`); secondary successful-only
    median 267,578 vs. 196,101 ms is not significant (`p = 0.0890`, `p_holm = 0.178`,
    `δ = +0.46`). Only the supportive handshake-level log-rank (which ignores within-seed
    dependence) gives KM median 271,617 vs. 195,800 ms (`p = 0.00164`, `p_holm = 0.00492`).

#### 17.4.3 `classical` vs. `(a) baseline_sig`

- **Chain CSMA (6 cells):** HSR 100 % vs. 100 % (`p_holm = 1.0`). In all 6/6 cells,
  `classical` has lower latency (8.6×–11.4× lower median: 235–1,301 ms vs. 2,213–14,865 ms),
  lower RMST, and lower `E_tot` (5.0×–13.8× lower: 1.92–7.35 mJ vs. 9.50–101.68 mJ):
  `lat_ms`, `E_tot`, `rmst` all `p_holm = 0.0185`, `δ = −1.00`; log-rank
  `p_holm = 0.000356`.
- **Chain TSCH B0 (6 cells):** HSR 100 % vs. 100 % (`p_holm = 1.0`). In all 6/6 cells,
  `classical` has lower latency (8.1×–18.0× lower median: 991–9,238 ms vs.
  12,571–99,175 ms), lower `E_tot` (4.1×–8.6× lower: 1.61–5.86 mJ vs. 6.67–50.07 mJ), and
  lower `E_tot+L` (5.6×–11.1× lower: 1.59–6.55 mJ vs. 8.92–72.76 mJ): `lat_ms`, `E_tot`,
  `E_tot+L`, `rmst` all `p_holm = 0.0228`, `δ = −1.00`; log-rank `p_holm = 0.000427`
  (5/6 cells) and `0.000449` (h5 p100).
- **Storm (20-node TSCH B8):**
  - Network (`storm_net`): HSR 100.00 % (190/190) vs. 83.16 % (158/190),
    `p_holm = 0.00596`, `δ = +0.90`; storm PDR 99.24 % vs. 95.68 %, `p_holm = 0.0164`,
    `δ = +0.88`; cool PDR 99.89 % vs. 99.74 % (`p_holm = 1.0`); `psw_rate` 0.0356 vs.
    0.2556 (`p_holm = 0.00713`, `δ = −0.96`); TSCH leaves storm 0.0 vs. 0.8
    (`p_holm = 0.638`), cool 0.0 vs. 0.0 (`p_holm = 1.0`); E/node net 3.99 vs. 72.86 mJ
    (`p_holm = 0.00566`, `δ = −1.00`); E/node +listen 4.55 vs. 142.63 mJ
    (`p_holm = 0.00566`, `δ = −1.00`).
  - Latency (`storm_latency`): **primary seed RMST** 22,753 vs. 510,339 ms
    (`p_holm = 0.00164`, `δ = −1.00`); secondary successful-only median 9,589 vs.
    425,268 ms (`p_holm = 0.00164`, `δ = −1.00`); supportive log-rank KM median 9,520 vs.
    487,163 ms (`p_holm = 6.55e-94`).

#### 17.4.4 `(c) kem_auth_pqfrag` vs. `(a) baseline_sig`

- **Chain CSMA (6 cells):** HSR 100 % vs. 100 % (`p_holm = 1.0`). In all 6/6 cells, `(c)`
  has lower latency (1,344–8,196 ms vs. 2,213–14,865 ms), lower RMST, and lower `E_tot`
  (6.11–55.43 mJ vs. 9.50–101.68 mJ): `lat_ms`, `E_tot`, `rmst` all `p_holm = 0.0185`,
  `δ = −1.00`; log-rank `p_holm = 0.000356` (5/6 cells) and `0.000466` (h1 p100).
- **Chain TSCH B0 (6 cells):** HSR 100 % vs. 100 % (`p_holm = 1.0`). In all 6/6 cells,
  `(c)` has lower latency (8,131–44,237 ms vs. 12,571–99,175 ms), lower `E_tot`
  (4.20–31.56 mJ vs. 6.67–50.07 mJ), and lower `E_tot+L` (4.47–38.04 mJ vs.
  8.92–72.76 mJ): `lat_ms`, `E_tot`, `E_tot+L`, `rmst` all `p_holm = 0.0228`, `δ = −1.00`;
  log-rank `p_holm = 0.000427` (5/6 cells) and `0.000449` (h3 p100).
- **Storm (20-node TSCH B8):**
  - Network (`storm_net`): HSR 100.00 % (190/190) vs. 83.16 % (158/190),
    `p_holm = 0.00596`, `δ = +0.90`; **storm PDR 88.46 % vs. 95.68 %** (`(c)` lower,
    `p_holm = 0.00759`, `δ = −0.96`; cause not measured — see Section 17.5); cool PDR
    99.70 % vs. 99.74 % (`p_holm = 1.0`); `psw_rate` 0.2673 vs. 0.2556 (`p_holm = 1.0`);
    TSCH leaves storm 0.6 vs. 0.8 (`p_holm = 1.0`), cool 0.2 vs. 0.0 (`p_holm = 1.0`);
    E/node net 46.32 vs. 72.86 mJ (`p_holm = 0.0440`, `δ = −0.82`); E/node +listen
    70.91 vs. 142.63 mJ (`p_holm = 0.00967`, `δ = −0.94`).
  - Latency (`storm_latency`): **primary seed RMST** 241,575 vs. 510,339 ms
    (`p_holm = 0.00164`, `δ = −0.98`); secondary successful-only median 196,101 vs.
    425,268 ms (`p_holm = 0.00176`, `δ = −0.94`); supportive log-rank KM median 195,800 vs.
    487,163 ms (`p_holm = 5.35e-26`).

### 17.5 Limitations (Phase 4.8b K1)

1. **`CRYPTO` energy is a quoted lower bound:** `ENERGEST_TYPE_CRYPTO` uses quoted
   Cortex-M4 assembly cycle counts (`pqm4` `m4fstack`/`m4f` commit `3d30868` and Fujii &
   Aranha, LATINCRYPT 2017 Table 2), whereas the Cooja firmware compiles portable C
   (Monocypher 4.0.3 and PQClean `clean`). `E_crypto`, `E_tot`, and `E_tot+L` therefore
   represent a lower bound for optimised Cortex-M4 deployments; all four systems are
   calibrated under the same rule.
2. **`(a) baseline_sig` storm HSR sensitivity to M1 RTO:** as recorded in Section 16.2,
   `(a)`'s 20-node TSCH B8 storm HSR is sensitive to the M1 RTO (seed 1: 16/19 vs. 8/19).
   In K1, `(a)` runs with the prior-phase full-datagram RTO rule (`S->tx.block_payload`),
   whereas `classical` RAW messages compute the queue gate and RTO from actual message
   length (`min(S->tx.len, S->tx.block_payload)`).
3. **Lower storm background PDR for `(c)` than for `(a)` (open question):** in the 20-node
   TSCH B8 storm, `(c)` achieves 88.46 % storm background PDR vs. 95.68 % for `(a)`
   (`p_holm = 0.00759`, `δ = −0.96`). No queue or RPL diagnosis run was executed for `(a)`
   vs. `(c)` under TSCH B8, so the cause of this PDR difference was not measured and
   remains an open question.
4. **Hybrid static authentication is ML-KEM-512 only:** `hybrid` combines X25519 and
   ML-KEM-512 for ephemeral key exchange (hybrid confidentiality and PFS), whereas mutual
   authentication relies solely on pre-provisioned static ML-KEM-512 keys (no hybrid
   static Ed25519 or static X25519 authentication).
5. **CSMA `E_listen` and `E_tot+L`:** on always-on CSMA (`duty_pct` 99.90–100.00 %),
   background subtraction clamps net `e_listen_net_mj` to 0 in all 240/240 CSMA runs, so
   `e_total_with_listen_net_mj` omits `e_radio_rx_mj` and is invalid on CSMA (marked
   `valid = False` and excluded from `chain_csma` Holm; original 144-test `p_holm` kept in
   `p_holm_all144`).
6. **Per-node `max(0.0, delta - bg)` clamping audit on K1 TSCH runs:** re-parsing all 280
   K1 TSCH logs (`K1_tsch_clamping_audit.csv`, `K1_tsch_unclamped_runs.csv`) shows that
   per-node clamping affects **2/240 TSCH chain runs** (`baseline_sig` `e_rx` only: 3/240
   node observations, clipped node values −0.0766 to −0.0268 mJ, run diffs −0.1034 and
   −0.0334 mJ; 0/60 runs affected for `classical`, `hybrid`, `(c)`, and 0/240 for `e_tx`
   and `e_listen`; `h5 p85 baseline_sig` median `E_tot` 50.0723 → 50.0206 mJ) and **34/40
   TSCH storm runs** (primarily `e_rx`: `classical` 10/10 runs, `hybrid` 7/10, `(c)` 7/10,
   `(a)` 10/10; `e_tx`: `classical` 5/10, `hybrid` 1/10, `(c)` 1/10, `(a)` 0/10;
   `e_listen`: `classical` 5/10, all PQC systems 0/10). Recomputing `E_tot` and `E_tot+L`
   without clamping (`summary_K1_chain.csv`, `summary_K1_storm.csv`, preserving all
   original columns) shifts storm mean `E/node net` by −0.08 to −0.69 mJ (`classical`
   3.99 → 3.91, `hybrid` 51.73 → 51.44, `(c)` 46.32 → 46.20, `(a)` 72.86 → 72.17 mJ) and
   `E/node +listen` by 0.00 to −0.02 mJ (`classical` 4.55 → 4.53, `hybrid` 76.79 → 76.77,
   `(c)` 70.91 → 70.91, `(a)` 142.63 → 142.63 mJ). Every MWU `p`, Cliff's `δ`, and
   `p_holm` in `chain_tsch_b0` (144/144) and `storm_net` (32/32) is unchanged
   (`p_holm_unclamped == p_holm` in 0/288 chain and 0/44 storm changes).
