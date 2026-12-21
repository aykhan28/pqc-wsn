# Phase 4 Results: 20-Seed Multi-Hop Evaluation

This document reports the Phase 4 evaluation of the unified PQC-WSN stack
(`docs/ARCHITECTURE.md`):

- 1,160 Cooja simulations in total, all of which completed (0 failed or aborted runs).
- Descriptive statistics with 95 % confidence intervals.
- Hypothesis tests with Holm-Bonferroni correction and effect sizes.
- The status of the Phase 1 success criteria (`docs/RESEARCH_PROPOSALS.md`).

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
- In the 5-hop RAW runs the responder retransmits its 1200-byte datagrams, but the
  initiator never assembles M2:
  - Datagrams are 12–13 fragments, reassembled hop by hop.
  - Neighbours two hops away contend for the medium (hidden terminals).
- This is the multi-hop fragmentation failure that the literature (G1/G2) reported only
  analytically.

**PQ-Frag makes the difference**
- PQ-Frag completes every 5-hop handshake.
- Fisher exact test: p = 1.5·10⁻¹¹, p_Holm = 1.3·10⁻⁹ for (c) vs (a) and (c) vs (b) in
  all four 5-hop cells.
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
- PQ-Frag spends this overhead to buy delivery beyond 3 hops and independence from stock
  buffer sizes (Section 3).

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

- With stock Contiki-NG buffers, standard 6LoWPAN cannot send a single PQC handshake
  message, even at 1 hop on a lossless channel.
- A 1200-byte datagram needs 12–13 fragments, but only 8 queue buffers exist, so the
  datagram is dropped at the sender.
- PQ-Frag sends k ≤ 4-frame blocks and checks `queuebuf_numfree()` before each block.
- This confirms why the main comparison uses `QUEUEBUF_CONF_NUM = 24` for (a) and (b).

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

| # | Criterion | Measured | Met |
|---|---|---|---|
| 1 | Handshake success at 5 hops, PRR 0.85, improved by ≥ 20 pp | +100 pp vs (a) and (b), CSMA and TSCH (0 → 100 %) | **Yes** |
| 1 | p95 latency at 5 hops, PRR 0.85, reduced by ≥ 30 % | (a) never succeeds at 5 hops, so the ratio is undefined. At 3 hops, (c) lowers median latency by 37–60 % vs (a) | Not measurable as specified |
| 1 | Energy at 5 hops, PRR 0.85, reduced by ≥ 30 % | Undefined for the same reason. At 1–3 hops, (c) saves 21–38 % | Not measurable as specified |
| 1 | Analytic model error reported | Analytic frame model within 1–3 frames (≤ 7 %) of measurement; P4 model −28 to −46 % | **Yes** |
| 2 | ≥ 40 % fewer bytes on air than ML-KEM + ML-DSA-44 | KEM-Auth (b): −48.2 to −51.4 % in all 8 cells | **Yes** |
| 2 | ≥ 30 % less energy per authenticated handshake | KEM-Auth (b): −49.4 to −56.1 % (ε = 0.2: −49.6 to −57.2 %) | **Yes** |
| 2 | All security lemmas proven | 19/19 Tamarin lemmas verified (Phase 3) | **Yes** |
| 3 | ≥ 15 % longer lifetime than fixed Level 3 | +34.1 % in the low-budget regime; +10.8 % over the whole compressed trace | **Partially** |
| 3 | Zero successful downgrades below the floor in all attack runs | 0/120 | **Yes** |

**Summary:** 6 of 9 criteria are fully met, 1 partially, and 2 are not measurable as
specified because the baseline never completes a 5-hop handshake. That outcome is a stronger
result than the criterion anticipated.

For information, the combined stack (c) gives 36.9–41.9 % fewer bytes and 21–38 % less
energy than (a). This is below the #2 thresholds, which were defined for KEM-Auth (b).

## 6. Findings and Limitations

### 6.1 Findings

1. **Standard 6LoWPAN fails for PQC beyond 3 hops.**
   - Neither the signature baseline nor signatureless KEM-Auth completes a 5-hop handshake.
   - This holds on both MACs, even without channel loss, and even with 24 queue buffers.
   - With stock buffers, neither completes a single 1-hop handshake.
   - PQ-Frag completes 100 % of these handshakes at a cost of 1–2 selective repairs.
2. **Removing signatures is the largest single saving.**
   - KEM-Auth halves bytes, frames and energy relative to ML-KEM + ML-DSA-44.
   - It cuts median latency by 36–53 %.
3. **PQ-Frag trades overhead for reliability.**
   - Where (b) still works (1–3 hops), (c) costs 15–30 % more bytes and 33–66 % more energy.
   - PQ-Frag is worth enabling for deep or buffer-constrained networks.
   - Choosing between RAW and PQ-Frag by hop count is a natural extension of the controller.
4. **CRYPTO energy is secondary.**
   - Calibrated pqm4 cycles contribute 0.7–15 % (KEM-Auth) and 3.7–28 % (ML-DSA baseline)
     of the handshake energy.
   - The 0–20 % wait-state band does not change any conclusion.
5. **Downgrade protection holds in the running system, not only in the Tamarin model.**
   - Forged REJECTs and in-flight suite tampering never lowered the established level.
   - Tampering costs latency (one restart).

### 6.2 Limitations

| # | Limitation |
|---|---|
| L1 | Native Cooja motes do not model CPU time. Crypto latency and energy come from pqm4 cycle counts at 64 MHz; their effect is small (finding 4). |
| L2 | HSR outcomes are deterministic per configuration in this chain topology, so confidence intervals reflect n = 20 rather than run-to-run variance. Random topologies and interference are future work. |
| L3 | The adaptive scenario uses a time-compressed battery trace and a scripted PRR ramp. Absolute lifetime numbers apply to handshake energy only, not to application traffic. |
| L4 | In Experiment A, (d) runs at ML-KEM-1024, so its costs versus (c) at ML-KEM-512 reflect the security level, not controller overhead. |
| L5 | Frame and byte counters count each distinct link-layer frame once. MAC retransmissions appear in Energest TX time (radio energy), not in the frame counts. |

## 7. Reproduction and Artefacts

```bash
.venv/bin/python scripts/run_experiments.py build               # 12 firmware variants
.venv/bin/python scripts/run_experiments.py run A --seeds 1-20  # B: --seeds 1-5, C: 1-20
.venv/bin/python scripts/run_experiments.py parse A             # also B, C
.venv/bin/python scripts/analyze_results.py
```

- **Runtime:** one 1-seed pilot of Experiment A (48 runs) took 190 s with 5 parallel Cooja
  JVMs, using at most 2.0 GB of RAM. The full matrix (A + B + C) took about 85 min with 6 workers.
- **Memory isolation:** every JVM runs in a `systemd-run --user --scope` with
  `MemoryMax=1200M`.

| Artefact | Content |
|---|---|
| `experiments/results/{A,B,C}_handshakes.csv`, `*_runs.csv` | One row per handshake / run (raw parsed data) |
| `experiments/results/summary_cells.csv` | Per-cell descriptive statistics and CIs |
| `experiments/results/summary_stats.csv` | 142 tests: p, p_Holm, effect sizes |
| `experiments/results/summary_attack.csv`, `summary_adaptive.csv`, `summary_stock_queuebuf.csv` | Experiments B and C |
| `experiments/results/summary_criteria.csv` | Section 5 |
| `experiments/results/tables.md` | Full Markdown tables |
| `figures/fig1_hsr_vs_hops` … `fig5_adaptive_and_downgrade` (`.png` at 300 dpi, `.pdf`) | Figures 1–5 |

All figures use a validated colour-blind-safe palette with redundant hatching or markers.
