# Phase 4.7b Close-out: Ephemeral TSCH Cells vs. BURST 0 / BURST 8 (Experiment J3)

Scope: the full 10-seed matrix of the fragmentation-aware ephemeral TSCH cells
(docs/ARCHITECTURE.md Section 2.6) on Orchestra, against BURST 0 (`b0`) and
BURST 8 (`b8`). Every number below is taken from the J3 tables in
`experiments/results/phase4_7b/`; no run was added for this note.

| Item | Value |
|---|---|
| Firmware | commit `a3de7ab` (`build/fw/J3_fw_commit.txt`, `fw_commit` column of every J3 CSV) |
| Build flags | `b0`, `b8` and `eph` built with the same probe / log flags (`PQCW_DIAG=1`, `PQCW_QPROBE=1`, `PQCW_UALOG=1`, `PQCW_FIX47=1`); no EB-guard ablation |
| Chain | 3 / 5 hops x RX 1.00 / 0.85 x (c) `kem_auth_pqfrag`, (d) `full_adaptive` x `b0` / `b8` / `eph` |
| Storm | 20-node TSCH storm, (c) and (d) + admission x `b0` / `b8` / `eph`, 600 s recovery window |
| Seeds | 1-10 |
| Runs | **300/300 completed** (240 chain, 60 storm), 0 failed |
| Unit tests / builds | 4/4 unit-test binaries pass; 12 firmware builds, 0 warnings |

Statistics follow Phase 4.7a: HSR with Wilson 95 % CIs (chain: Fisher exact test;
storm: Mann-Whitney U on per-run values); latency medians and pooled p95 with
seed-bootstrap CIs; time to success with failures censored at the 900 s deadline
(Kaplan-Meier median, log-rank test, seed-level RMST with Mann-Whitney U).
Tested contrasts: `eph`-`b0` and `eph`-`b8` in the same cell. Holm-Bonferroni
per family: chain (96 tests), storm network metrics (28), storm latency (16).
`b8`-`b0` was not part of these families. It was tested afterwards (Phase 4.8a,
`scripts/analyze_phase48a.py`, no new runs) on the same J3 tables with the same
methods, in three Holm families of its own (chain 48, storm network 14, storm
latency 8 tests): `experiments/results/phase4_8/J3_b8_vs_b0_tests.csv`. The
`eph` families and their p values are unchanged.

Sources: `summary_J3_chain.csv`, `summary_J3_chain_tests.csv`,
`summary_J3_storm.csv`, `summary_J3_storm_tests.csv`,
`summary_J3_storm_latency_tests.csv`, `J3_seed_metrics.csv`, `J3_seed_tables.md`.

## 1. Chain

HSR is 10/10 (100 %, Wilson CI 72-100 %) in all 24 chain cells, so the
comparison rests on latency. No chain run had a 6LoWPAN buffer drop at the root
or a time-source loss; the ephemeral runs had no leaked record, cell or queued
frame and no failed counter-consistency check.

Median handshake latency in s (seed-bootstrap 95 % CI):

| System | Hops | RX | b0 | b8 | eph |
|---|---|---|---|---|---|
| (c) | 3 | 1.00 | 9.5 (9.5-9.6) | 22.8 (22.5-22.9) | 7.5 (7.3-7.9) |
| (c) | 3 | 0.85 | 21.8 (19.5-29.5) | 28.5 (26.1-34.7) | 19.0 (16.7-24.1) |
| (c) | 5 | 1.00 | 15.1 (15.1-15.5) | 45.8 (45.3-46.1) | 15.6 (14.9-22.5) |
| (c) | 5 | 0.85 | 44.2 (39.1-48.7) | 49.5 (40.0-55.7) | 33.3 (25.9-38.3) |
| (d) | 3 | 1.00 | 13.1 (13.0-13.2) | 51.4 (50.5-51.7) | 12.3 (12.2-15.7) |
| (d) | 3 | 0.85 | 32.2 (28.9-39.1) | 45.8 (41.0-59.5) | 29.3 (24.0-33.9) |
| (d) | 5 | 1.00 | 20.2 (20.2-20.7) | 86.6 (85.4-90.6) | 43.4 (41.3-48.8) |
| (d) | 5 | 0.85 | 60.6 (54.6-66.1) | 82.0 (71.6-92.9) | 61.0 (51.2-66.0) |

### 1.1 BURST 8 vs. BURST 0

**In the chain, `b8` is slower than `b0` in all eight cells**: its median latency is
higher in every cell (by 1.12x to 4.28x), with non-overlapping CIs in the four
RX 1.00 cells (e.g. (d) 5 hops: 86.6 s vs. 20.2 s). `b8` also has more relay
6LoWPAN buffer drops than `b0` in every chain cell (mean per run, e.g. (d) 5 hops
RX 1.00: 70.0 vs. 4.1; not tested).

Holm-adjusted p of `b8`-`b0` (Phase 4.8a family, chain, 48 tests):

| System | Hops | RX | latency (MWU) | log-rank | RMST | Cliff's delta (lat) | e_total (MWU) |
|---|---|---|---|---|---|---|---|
| (c) | 3 | 1.00 | 0.0080 | 0.0002 | 0.0080 | +1.00 | 0.0080 |
| (c) | 3 | 0.85 | 0.489 | 0.884 | 0.489 | +0.60 | 0.0152 |
| (c) | 5 | 1.00 | 0.0080 | 0.0001 | 0.0080 | +1.00 | 0.0080 |
| (c) | 5 | 0.85 | 1.0 | 1.0 | 1.0 | +0.28 | 1.0 |
| (d) | 3 | 1.00 | 0.0080 | 0.0002 | 0.0080 | +1.00 | 0.0080 |
| (d) | 3 | 0.85 | 0.294 | 0.201 | 0.294 | +0.66 | 0.0119 |
| (d) | 5 | 1.00 | 0.0080 | 0.0001 | 0.0080 | +1.00 | 0.0080 |
| (d) | 5 | 0.85 | 0.033 | 0.0115 | 0.033 | +0.86 | 0.051 |

The latency difference is significant after Holm in the four RX 1.00 cells and in
(d) 5 hops RX 0.85; in the other three RX 0.85 cells it is not. HSR: Holm p = 1.0
in all cells (100 % everywhere). Handshake energy is higher with `b8` (Holm p <
0.05 in six cells); the per-handshake duty cycle is lower with `b8` in the four
RX 1.00 cells (Holm p = 0.0080, Cliff's delta -1.00) and not different at RX 0.85.

### 1.2 Ephemeral cells vs. BURST 8

Holm-adjusted p, log-rank (session origin) / seed RMST:

| System | Hops | RX | eph median vs. b8 (s) | log-rank | RMST |
|---|---|---|---|---|---|
| (c) | 3 | 1.00 | 7.5 vs. 22.8 | 0.0003 | 0.016 |
| (c) | 3 | 0.85 | 19.0 vs. 28.5 | 0.028 | 0.077 |
| (c) | 5 | 1.00 | 15.6 vs. 45.8 | 0.0003 | 0.016 |
| (c) | 5 | 0.85 | 33.3 vs. 49.5 | 0.022 | 0.113 |
| (d) | 3 | 1.00 | 12.3 vs. 51.4 | 0.0003 | 0.016 |
| (d) | 3 | 0.85 | 29.3 vs. 45.8 | 0.013 | 0.063 |
| (d) | 5 | 1.00 | 43.4 vs. 86.6 | 0.0003 | 0.016 |
| (d) | 5 | 0.85 | 61.0 vs. 82.0 | 0.016 | 0.077 |

`eph` has a lower median than `b8` in all eight cells; the log-rank difference is
significant after Holm in all eight, the seed-level RMST difference only in the
four RX 1.00 cells.

### 1.3 Ephemeral cells vs. BURST 0

| System | Hops | RX | eph median vs. b0 (s) | log-rank | RMST | Cliff's delta (lat) |
|---|---|---|---|---|---|---|
| (c) | 3 | 1.00 | 7.5 vs. 9.5 | 0.0003 | 0.016 | -1.00 |
| (c) | 3 | 0.85 | 19.0 vs. 21.8 | 1.0 | 1.0 | -0.40 |
| (c) | 5 | 1.00 | 15.6 vs. 15.1 | 1.0 | 1.0 | +0.22 |
| (c) | 5 | 0.85 | 33.3 vs. 44.2 | 0.020 | 0.137 | -0.78 |
| (d) | 3 | 1.00 | 12.3 vs. 13.1 | 1.0 | 0.897 | -0.60 |
| (d) | 3 | 0.85 | 29.3 vs. 32.2 | 1.0 | 1.0 | -0.40 |
| (d) | 5 | 1.00 | 43.4 vs. 20.2 | 0.0003 | 0.016 | +1.00 |
| (d) | 5 | 0.85 | 61.0 vs. 60.6 | 1.0 | 1.0 | -0.04 |

- `eph` is faster than `b0` with both tests significant in one cell, (c) 3 hops
  RX 1.00 (7.5 s vs. 9.5 s); in (c) 5 hops RX 0.85 only the log-rank test is
  significant.
- **In (d) 5 hops RX 1.00, `eph` is slower than `b0`**: 43.4 s vs. 20.2 s median
  (p95 51.2 s vs. 20.9 s), Cliff's delta +1.00, Holm p = 0.0003 (log-rank) and
  0.016 (RMST).
- The other five cells show no Holm-significant difference.
- `eph` has a higher mean radio on time than `b0` at the root and the relays in
  all eight cells (e.g. (d) 5 hops RX 1.00, relay mean 4902 ms vs. 1051 ms) and a
  higher per-handshake duty cycle (Holm p = 0.016 in every cell).

## 2. Storm (20 nodes, 190 handshakes per cell)

| System | Mode | HSR % (Wilson CI) | PDR storm % | PDR recovery % | Time-source losses / run (min-max) | TSCH leaves (storm) / run | Relay 6LoWPAN drops / run |
|---|---|---|---|---|---|---|---|
| (c) | b0 | 54.2 (47.1-61.1) | 45.2 | 83.1 | 163.2 (121-210) | 26.1 | 163.3 |
| (c) | b8 | 100.0 (98.0-100) | 89.2 | 99.97 | 4.9 (1-13) | 0.5 | 317.9 |
| (c) | eph | 51.6 (44.5-58.6) | 40.0 | 71.8 | 170.6 (63-254) | 28.8 | 105.2 |
| (d) + adm. | b0 | 54.7 (47.6-61.7) | 56.7 | 85.6 | 194.8 (123-255) | 33.9 | 112.2 |
| (d) + adm. | b8 | 92.6 (88.0-95.6) | 94.2 | 99.9 | 2.5 (0-9) | 1.0 | 502.4 |
| (d) + adm. | eph | 51.6 (44.5-58.6) | 55.2 | 86.0 | 218.7 (167-282) | 37.2 | 133.0 |

Relays = hop-1 nodes, storm phase. The root had no 6LoWPAN buffer drop in any
storm run.

- **`eph` is not distinguishable from `b0` in the storm**: all 14 network tests
  (HSR, PDR storm / recovery, parent-switch rate, TSCH leaves storm / recovery,
  energy per node) and all 8 latency tests (seed median, seed RMST, log-rank
  session / scheduled origin) of `eph`-`b0` have Holm p = 1.0, for both systems.
- **`b8` is superior to `eph` in HSR, PDR and time-source loss**: HSR
  (Holm p = 0.0017 (c), 0.0039 (d)), storm PDR (0.0042, 0.0042), TSCH leaves
  during the storm (0.0033, 0.0033), seed RMST (0.0022, 0.0036) and log-rank
  (< 0.0001 for both origins and systems). Recovery PDR is significant for (c)
  (0.030) but not for (d) + admission (1.0). Time-source losses per run were
  1-13 ((c)) and 0-9 ((d)) with `b8` against 63-254 and 167-282 with `eph`
  (per-seed counts, not tested). Energy per node: no Holm-significant
  difference (0.68, 1.0).
- `b8` had the highest relay 6LoWPAN buffer drops of the three modes in the storm
  (317.9 and 502.4 per run; not tested).
- **`b8` vs. `b0`** (Phase 4.8a families; Holm p for (c) / (d) + admission): HSR
  0.0009 / 0.0020; storm PDR 0.0020 / 0.0020; recovery PDR 0.0034 / 0.054;
  parent-switch rate 0.0020 / 0.0020; TSCH leaves during the storm 0.0017 /
  0.0017, during recovery 0.0105 / 0.336; energy per node 0.063 / 0.336. Latency:
  seed RMST 0.0007 / 0.0013, log-rank (session and scheduled origin) < 0.0001 for
  both; per-seed median of the successful handshakes 0.045 / 0.042, lower with
  `b8` for (c) (pooled median 170.6 s vs. 299.2 s) and higher with `b8` for (d) +
  admission (201.2 s vs. 80.9 s).

## 3. Known limitations

1. **Retries hidden from link-stats.** A successful frame in ephemeral cells is
   reported to link-stats as one acknowledged transmission; its retransmissions
   in ephemeral cells before the ACK are hidden from the ETX estimate, and a
   failed one is not reported at all (docs/ARCHITECTURE.md Section 2.6.8; the
   hidden attempts are counted apart as `ls_eph_noack_tx`). RPL parent selection
   in the `eph` runs therefore used an ETX that does not include these attempts.
2. **J0-J2 tuning on seed 1.** The Stage 1 smoke test and both revisions (J0, J1,
   J2) that led to the `a3de7ab` design were run on seed 1 only (J2 also on seeds
   2-3 for the one failed J1 configuration, (c) 5 hops RX 0.85). Seed 1 (and seeds
   2-3 for that cell) of J3 is therefore not independent of the design choices.
3. `b8`-`b0` was tested after the J3 analysis (Phase 4.8a), in separate Holm
   families on the same data; the comparison was not pre-specified with the
   `eph` contrasts.
4. Chain cells have one handshake per run (n = 10 per cell); chain HSR is 100 %
   everywhere and cannot separate the modes.

## 4. Decision

**BURST 8 remains the reference configuration for Phase 4.8.** Ephemeral cells
(`a3de7ab`) are not adopted as the default: in the storm they are not
distinguishable from BURST 0 and are worse than BURST 8 in HSR, PDR and TSCH
stability; in the chain they are faster than BURST 8 but not consistently
faster than BURST 0, and slower than BURST 0 in (d) 5 hops RX 1.00.

## 5. Open questions (causes not measured in J3)

The following were observed but their causes were not measured; they are not
attributed to any mechanism here.

1. Why `b8` is slower than `b0` in every chain cell.
2. Why `eph` is slower than `b0` in (d) 5 hops RX 1.00 but not in (c) 5 hops
   RX 1.00 or in the RX 0.85 cells.
3. Why `eph` brings no measurable storm improvement over `b0`, while its
   time-source losses and TSCH leaves are of the same magnitude as with `b0`
   (Section 2 table).
4. Why `b8` reaches the highest storm HSR / PDR despite the highest relay
   6LoWPAN buffer drops.
5. Whether the hidden ephemeral-cell retries (limitation 1) affect RPL parent
   selection, and with it any of the results above.
6. Whether `eph` has a higher radio on time than `b0` because of the cells
   themselves or because of a longer handshake.
