## Table A1 - Experiment A per-cell results (successful handshakes)

| MAC | PRR | Hops | System | HSR % [95 % CI] | p50 ms | p95 ms | Frames | Bytes | NACKs | Radio mJ | Crypto mJ | Total mJ | CI lo | CI hi | Total mJ eps=0.2 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| csma | 1.00 | 1 | (a) ML-KEM + ML-DSA | 100 [84, 100] | 2147 | 2237 | 74 | 8565 | 0.00 | 7.61 | 1.866 | 9.47 | 9.47 | 9.49 | 9.85 |
| csma | 1.00 | 1 | (b) KEM-Auth | 100 [84, 100] | 1094 | 1189 | 40 | 4357 | 0.00 | 4.02 | 0.447 | 4.46 | 4.46 | 4.48 | 4.55 |
| csma | 1.00 | 1 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 1344 | 1460 | 50 | 5004 | 0.00 | 5.67 | 0.447 | 6.12 | 6.11 | 6.13 | 6.21 |
| csma | 1.00 | 1 | (d) Full adaptive | 100 [84, 100] | 1840 | 1986 | 68 | 7099 | 0.00 | 7.57 | 0.751 | 8.32 | 8.31 | 8.33 | 8.47 |
| csma | 1.00 | 3 | (a) ML-KEM + ML-DSA | 100 [84, 100] | 5140 | 7877 | 236 | 27684 | 0.00 | 25.78 | 1.866 | 27.64 | 26.37 | 29.18 | 28.02 |
| csma | 1.00 | 3 | (b) KEM-Auth | 100 [84, 100] | 2832 | 3272 | 119 | 13458 | 0.00 | 12.60 | 0.447 | 13.05 | 12.99 | 13.11 | 13.14 |
| csma | 1.00 | 3 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 3222 | 3489 | 160 | 17468 | 0.50 | 21.32 | 0.447 | 21.76 | 21.40 | 22.13 | 21.85 |
| csma | 1.00 | 3 | (d) Full adaptive | 100 [84, 100] | 5247 | 8201 | 235 | 26222 | 1.10 | 30.67 | 0.751 | 31.42 | 30.35 | 32.59 | 31.57 |
| csma | 1.00 | 5 | (a) ML-KEM + ML-DSA | 0 [0, 16] | – | – | – | – | – | – | – | – | – | – | – |
| csma | 1.00 | 5 | (b) KEM-Auth | 0 [0, 16] | – | – | – | – | – | – | – | – | – | – | – |
| csma | 1.00 | 5 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 7124 | 7641 | 328 | 33194 | 1.75 | 41.31 | 0.447 | 41.76 | 41.15 | 42.44 | 41.85 |
| csma | 1.00 | 5 | (d) Full adaptive | 100 [84, 100] | 10226 | 12784 | 465 | 48072 | 2.15 | 57.86 | 0.751 | 58.61 | 57.41 | 59.88 | 58.76 |
| csma | 0.85 | 1 | (a) ML-KEM + ML-DSA | 100 [84, 100] | 2815 | 3197 | 73 | 8539 | 0.00 | 10.02 | 1.866 | 11.89 | 11.63 | 12.17 | 12.26 |
| csma | 0.85 | 1 | (b) KEM-Auth | 100 [84, 100] | 1476 | 1709 | 39 | 4333 | 0.00 | 5.25 | 0.447 | 5.70 | 5.58 | 5.83 | 5.79 |
| csma | 0.85 | 1 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 1815 | 1988 | 50 | 4988 | 0.00 | 7.14 | 0.447 | 7.59 | 7.44 | 7.74 | 7.68 |
| csma | 0.85 | 1 | (d) Full adaptive | 100 [84, 100] | 2524 | 2884 | 68 | 7145 | 0.00 | 9.87 | 0.751 | 10.62 | 10.41 | 10.83 | 10.77 |
| csma | 0.85 | 3 | (a) ML-KEM + ML-DSA | 100 [84, 100] | 7032 | 9897 | 245 | 28865 | 0.00 | 36.48 | 1.866 | 38.34 | 36.15 | 40.84 | 38.72 |
| csma | 0.85 | 3 | (b) KEM-Auth | 100 [84, 100] | 3972 | 5768 | 132 | 14942 | 0.00 | 18.97 | 0.447 | 19.42 | 17.71 | 21.35 | 19.50 |
| csma | 0.85 | 3 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 4358 | 4983 | 160 | 17449 | 0.60 | 27.66 | 0.447 | 28.11 | 27.53 | 28.69 | 28.20 |
| csma | 0.85 | 3 | (d) Full adaptive | 100 [84, 100] | 6135 | 9683 | 227 | 25368 | 1.05 | 38.78 | 0.751 | 39.53 | 38.10 | 41.31 | 39.68 |
| csma | 0.85 | 5 | (a) ML-KEM + ML-DSA | 0 [0, 16] | – | – | – | – | – | – | – | – | – | – | – |
| csma | 0.85 | 5 | (b) KEM-Auth | 0 [0, 16] | – | – | – | – | – | – | – | – | – | – | – |
| csma | 0.85 | 5 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 7842 | 9861 | 329 | 33287 | 1.70 | 55.39 | 0.447 | 55.84 | 54.28 | 57.47 | 55.93 |
| csma | 0.85 | 5 | (d) Full adaptive | 100 [84, 100] | 12416 | 15538 | 465 | 47936 | 2.15 | 77.44 | 0.751 | 78.19 | 76.43 | 79.87 | 78.34 |
| tsch | 1.00 | 1 | (a) ML-KEM + ML-DSA | 100 [84, 100] | 12202 | 12544 | 73 | 8478 | 0.00 | 4.81 | 1.866 | 6.68 | 6.66 | 6.71 | 7.05 |
| tsch | 1.00 | 1 | (b) KEM-Auth | 100 [84, 100] | 6414 | 6630 | 39 | 4288 | 0.00 | 2.48 | 0.447 | 2.93 | 2.92 | 2.94 | 3.02 |
| tsch | 1.00 | 1 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 8124 | 8506 | 49 | 4927 | 0.00 | 3.76 | 0.447 | 4.21 | 4.20 | 4.22 | 4.30 |
| tsch | 1.00 | 1 | (d) Full adaptive | 100 [84, 100] | 11049 | 11450 | 66 | 6950 | 0.00 | 4.88 | 0.751 | 5.63 | 5.60 | 5.66 | 5.78 |
| tsch | 1.00 | 3 | (a) ML-KEM + ML-DSA | 100 [84, 100] | 24012 | 24435 | 222 | 26122 | 0.00 | 14.92 | 1.866 | 16.79 | 16.74 | 16.84 | 17.16 |
| tsch | 1.00 | 3 | (b) KEM-Auth | 100 [84, 100] | 15306 | 15710 | 118 | 13319 | 0.00 | 7.86 | 0.447 | 8.31 | 8.26 | 8.37 | 8.40 |
| tsch | 1.00 | 3 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 9510 | 9654 | 149 | 16350 | 0.00 | 12.70 | 0.447 | 13.15 | 13.11 | 13.19 | 13.24 |
| tsch | 1.00 | 3 | (d) Full adaptive | 100 [84, 100] | 13063 | 13224 | 200 | 22697 | 0.00 | 16.33 | 0.751 | 17.08 | 16.98 | 17.18 | 17.23 |
| tsch | 1.00 | 5 | (a) ML-KEM + ML-DSA | 0 [0, 16] | – | – | – | – | – | – | – | – | – | – | – |
| tsch | 1.00 | 5 | (b) KEM-Auth | 0 [0, 16] | – | – | – | – | – | – | – | – | – | – | – |
| tsch | 1.00 | 5 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 15144 | 15669 | 302 | 30666 | 1.00 | 22.24 | 0.447 | 22.68 | 22.60 | 22.78 | 22.77 |
| tsch | 1.00 | 5 | (d) Full adaptive | 100 [84, 100] | 20240 | 20776 | 411 | 42566 | 1.00 | 28.42 | 0.751 | 29.17 | 29.05 | 29.30 | 29.32 |
| tsch | 0.85 | 1 | (a) ML-KEM + ML-DSA | 100 [84, 100] | 24264 | 30671 | 72 | 8406 | 0.00 | 6.33 | 1.866 | 8.19 | 8.04 | 8.35 | 8.56 |
| tsch | 0.85 | 1 | (b) KEM-Auth | 100 [84, 100] | 11498 | 16703 | 39 | 4261 | 0.00 | 3.23 | 0.447 | 3.68 | 3.60 | 3.76 | 3.77 |
| tsch | 0.85 | 1 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 14378 | 18996 | 48 | 4883 | 0.00 | 4.60 | 0.447 | 5.05 | 4.96 | 5.14 | 5.14 |
| tsch | 0.85 | 1 | (d) Full adaptive | 100 [84, 100] | 20851 | 26722 | 67 | 6999 | 0.00 | 6.29 | 0.751 | 7.04 | 6.86 | 7.22 | 7.19 |
| tsch | 0.85 | 3 | (a) ML-KEM + ML-DSA | 100 [84, 100] | 46578 | 76984 | 231 | 27263 | 0.00 | 20.93 | 1.866 | 22.79 | 21.74 | 24.18 | 23.17 |
| tsch | 0.85 | 3 | (b) KEM-Auth | 100 [84, 100] | 26602 | 35132 | 119 | 13503 | 0.00 | 10.69 | 0.447 | 11.14 | 10.67 | 11.89 | 11.23 |
| tsch | 0.85 | 3 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 22191 | 33500 | 153 | 16811 | 0.40 | 16.43 | 0.447 | 16.87 | 16.44 | 17.35 | 16.96 |
| tsch | 0.85 | 3 | (d) Full adaptive | 100 [84, 100] | 32239 | 45445 | 217 | 24300 | 0.75 | 22.70 | 0.751 | 23.45 | 22.82 | 24.12 | 23.60 |
| tsch | 0.85 | 5 | (a) ML-KEM + ML-DSA | 0 [0, 16] | – | – | – | – | – | – | – | – | – | – | – |
| tsch | 0.85 | 5 | (b) KEM-Auth | 0 [0, 16] | – | – | – | – | – | – | – | – | – | – | – |
| tsch | 0.85 | 5 | (c) KEM-Auth + PQ-Frag | 100 [84, 100] | 43052 | 53342 | 327 | 33149 | 1.35 | 30.51 | 0.447 | 30.96 | 30.00 | 32.00 | 31.05 |
| tsch | 0.85 | 5 | (d) Full adaptive | 100 [84, 100] | 59394 | 79758 | 464 | 47956 | 1.95 | 42.04 | 0.751 | 42.79 | 41.33 | 44.45 | 42.94 |

## Table A2 - Hypothesis tests (Holm-Bonferroni over all rows)

| Comparison | MAC | Hops | PRR | Metric | Test | n_x | n_y | x (median/HSR) | y | Δ % | Effect | Size | p | p_Holm | Sig. |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| c vs a | csma | 1 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | csma | 1 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 1815 | 2815 | -35.5 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | csma | 1 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4990 | 8544 | -41.6 | cliffs_delta | -1.000 | 6.79e-08 | 7.30e-06 | True |
| c vs a | csma | 1 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 49.6 | 73.4 | -32.4 | cliffs_delta | -1.000 | 4.46e-08 | 5.22e-06 | True |
| c vs a | csma | 1 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 7.49 | 11.79 | -36.5 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | csma | 1 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs b | csma | 1 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 1815 | 1476 | 23.0 | cliffs_delta | 0.875 | 2.35e-06 | 8.24e-05 | True |
| c vs b | csma | 1 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4990 | 4344 | 14.9 | cliffs_delta | 1.000 | 6.79e-08 | 7.30e-06 | True |
| c vs b | csma | 1 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 49.6 | 39.7 | 24.9 | cliffs_delta | 1.000 | 3.49e-08 | 4.23e-06 | True |
| c vs b | csma | 1 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 7.49 | 5.628 | 33.1 | cliffs_delta | 1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | csma | 1 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| b vs a | csma | 1 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 1476 | 2815 | -47.6 | cliffs_delta | -1.000 | 6.79e-08 | 7.30e-06 | True |
| b vs a | csma | 1 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4344 | 8544 | -49.2 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | csma | 1 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 39.7 | 73.4 | -45.9 | cliffs_delta | -1.000 | 3.61e-08 | 4.33e-06 | True |
| b vs a | csma | 1 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 5.628 | 11.79 | -52.3 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | csma | 1 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | csma | 1 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 1344 | 2147 | -37.4 | cliffs_delta | -1.000 | 6.77e-08 | 7.30e-06 | True |
| c vs a | csma | 1 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 5000 | 8560 | -41.6 | cliffs_delta | -1.000 | 6.73e-08 | 7.30e-06 | True |
| c vs a | csma | 1 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 49.7 | 73.6 | -32.5 | cliffs_delta | -1.000 | 4.34e-09 | 5.33e-07 | True |
| c vs a | csma | 1 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 6.112 | 9.469 | -35.4 | cliffs_delta | -1.000 | 6.79e-08 | 7.30e-06 | True |
| c vs b | csma | 1 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs b | csma | 1 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 1344 | 1094 | 22.9 | cliffs_delta | 0.985 | 1.06e-07 | 7.30e-06 | True |
| c vs b | csma | 1 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 5000 | 4352 | 14.9 | cliffs_delta | 1.000 | 6.71e-08 | 7.30e-06 | True |
| c vs b | csma | 1 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 49.7 | 39.8 | 24.9 | cliffs_delta | 1.000 | 4.34e-09 | 5.33e-07 | True |
| c vs b | csma | 1 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 6.112 | 4.459 | 37.1 | cliffs_delta | 1.000 | 6.78e-08 | 7.30e-06 | True |
| b vs a | csma | 1 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| b vs a | csma | 1 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 1094 | 2147 | -49.1 | cliffs_delta | -1.000 | 6.78e-08 | 7.30e-06 | True |
| b vs a | csma | 1 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4352 | 8560 | -49.2 | cliffs_delta | -1.000 | 6.72e-08 | 7.30e-06 | True |
| b vs a | csma | 1 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 39.8 | 73.6 | -45.9 | cliffs_delta | -1.000 | 2.43e-09 | 3.02e-07 | True |
| b vs a | csma | 1 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 4.459 | 9.469 | -52.9 | cliffs_delta | -1.000 | 6.79e-08 | 7.30e-06 | True |
| c vs a | csma | 3 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | csma | 3 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 4358 | 7032 | -38.0 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | csma | 3 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.75e+04 | 2.635e+04 | -33.6 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | csma | 3 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 161.1 | 224.6 | -28.3 | cliffs_delta | -1.000 | 6.76e-08 | 7.30e-06 | True |
| c vs a | csma | 3 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 28.01 | 35.44 | -21.0 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | csma | 3 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs b | csma | 3 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 4358 | 3972 | 9.7 | cliffs_delta | 0.410 | 2.75e-02 | 7.97e-01 | False |
| c vs b | csma | 3 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.75e+04 | 1.348e+04 | 29.9 | cliffs_delta | 0.515 | 5.56e-03 | 1.67e-01 | False |
| c vs b | csma | 3 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 161.1 | 119.5 | 34.8 | cliffs_delta | 0.690 | 1.99e-04 | 6.56e-03 | True |
| c vs b | csma | 3 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 28.01 | 17.22 | 62.7 | cliffs_delta | 0.880 | 2.06e-06 | 7.42e-05 | True |
| b vs a | csma | 3 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| b vs a | csma | 3 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 3972 | 7032 | -43.5 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | csma | 3 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.348e+04 | 2.635e+04 | -48.9 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | csma | 3 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 119.5 | 224.6 | -46.8 | cliffs_delta | -1.000 | 6.71e-08 | 7.30e-06 | True |
| b vs a | csma | 3 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 17.22 | 35.44 | -51.4 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | csma | 3 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | csma | 3 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 3222 | 5140 | -37.3 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | csma | 3 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.748e+04 | 2.626e+04 | -33.4 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | csma | 3 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 160.6 | 223.7 | -28.2 | cliffs_delta | -1.000 | 6.58e-08 | 7.30e-06 | True |
| c vs a | csma | 3 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 21.74 | 26.35 | -17.5 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | csma | 3 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs b | csma | 3 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 3222 | 2832 | 13.8 | cliffs_delta | 0.845 | 5.17e-06 | 1.76e-04 | True |
| c vs b | csma | 3 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.748e+04 | 1.345e+04 | 30.0 | cliffs_delta | 1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | csma | 3 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 160.6 | 119.2 | 34.8 | cliffs_delta | 1.000 | 6.39e-08 | 7.28e-06 | True |
| c vs b | csma | 3 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 21.74 | 13.07 | 66.4 | cliffs_delta | 1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | csma | 3 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| b vs a | csma | 3 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 2832 | 5140 | -44.9 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | csma | 3 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.345e+04 | 2.626e+04 | -48.8 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | csma | 3 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 119.2 | 223.7 | -46.7 | cliffs_delta | -1.000 | 6.21e-08 | 7.15e-06 | True |
| b vs a | csma | 3 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 13.07 | 26.35 | -50.4 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | csma | 5 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 0 | – | risk_diff_pp | 100.000 | 1.45e-11 | 1.94e-09 | True |
| c vs b | csma | 5 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 0 | – | risk_diff_pp | 100.000 | 1.45e-11 | 1.94e-09 | True |
| b vs a | csma | 5 | 0.85 | hsr | fisher_exact | 20 | 20 | 0 | 0 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | csma | 5 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 0 | – | risk_diff_pp | 100.000 | 1.45e-11 | 1.94e-09 | True |
| c vs b | csma | 5 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 0 | – | risk_diff_pp | 100.000 | 1.45e-11 | 1.94e-09 | True |
| b vs a | csma | 5 | 1.00 | hsr | fisher_exact | 20 | 20 | 0 | 0 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | tsch | 1 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | tsch | 1 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 1.438e+04 | 2.426e+04 | -40.7 | cliffs_delta | -0.955 | 2.56e-07 | 1.05e-05 | True |
| c vs a | tsch | 1 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4902 | 8416 | -41.7 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | tsch | 1 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 48.45 | 71.55 | -32.3 | cliffs_delta | -1.000 | 6.66e-08 | 7.30e-06 | True |
| c vs a | tsch | 1 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 4.946 | 8.237 | -40.0 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | tsch | 1 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs b | tsch | 1 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 1.438e+04 | 1.15e+04 | 25.0 | cliffs_delta | 0.590 | 1.48e-03 | 4.74e-02 | True |
| c vs b | tsch | 1 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4902 | 4269 | 14.8 | cliffs_delta | 1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | tsch | 1 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 48.45 | 38.85 | 24.7 | cliffs_delta | 1.000 | 6.63e-08 | 7.30e-06 | True |
| c vs b | tsch | 1 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 4.946 | 3.663 | 35.0 | cliffs_delta | 1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | tsch | 1 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| b vs a | tsch | 1 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 1.15e+04 | 2.426e+04 | -52.6 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | tsch | 1 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4269 | 8416 | -49.3 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | tsch | 1 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 38.85 | 71.55 | -45.7 | cliffs_delta | -1.000 | 6.70e-08 | 7.30e-06 | True |
| b vs a | tsch | 1 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 3.663 | 8.237 | -55.5 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | tsch | 1 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | tsch | 1 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 8124 | 1.22e+04 | -33.4 | cliffs_delta | -1.000 | 6.76e-08 | 7.30e-06 | True |
| c vs a | tsch | 1 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4923 | 8449 | -41.7 | cliffs_delta | -1.000 | 6.79e-08 | 7.30e-06 | True |
| c vs a | tsch | 1 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 48.9 | 72.4 | -32.5 | cliffs_delta | -1.000 | 4.42e-08 | 5.22e-06 | True |
| c vs a | tsch | 1 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 4.201 | 6.68 | -37.1 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | tsch | 1 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs b | tsch | 1 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 8124 | 6414 | 26.7 | cliffs_delta | 1.000 | 6.76e-08 | 7.30e-06 | True |
| c vs b | tsch | 1 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4923 | 4293 | 14.7 | cliffs_delta | 1.000 | 6.78e-08 | 7.30e-06 | True |
| c vs b | tsch | 1 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 48.9 | 39.1 | 25.1 | cliffs_delta | 1.000 | 4.16e-08 | 4.95e-06 | True |
| c vs b | tsch | 1 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 4.201 | 2.934 | 43.2 | cliffs_delta | 1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | tsch | 1 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| b vs a | tsch | 1 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 6414 | 1.22e+04 | -47.4 | cliffs_delta | -1.000 | 6.76e-08 | 7.30e-06 | True |
| b vs a | tsch | 1 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 4293 | 8449 | -49.2 | cliffs_delta | -1.000 | 6.79e-08 | 7.30e-06 | True |
| b vs a | tsch | 1 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 39.1 | 72.4 | -46.0 | cliffs_delta | -1.000 | 5.32e-08 | 6.17e-06 | True |
| b vs a | tsch | 1 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 2.934 | 6.68 | -56.1 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | tsch | 3 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | tsch | 3 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 2.219e+04 | 4.658e+04 | -52.4 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | tsch | 3 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.681e+04 | 2.596e+04 | -35.3 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | tsch | 3 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 153.8 | 220.1 | -30.1 | cliffs_delta | -1.000 | 6.75e-08 | 7.30e-06 | True |
| c vs a | tsch | 3 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 16.68 | 21.7 | -23.1 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | tsch | 3 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs b | tsch | 3 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 2.219e+04 | 2.66e+04 | -16.6 | cliffs_delta | -0.530 | 4.32e-03 | 1.34e-01 | False |
| c vs b | tsch | 3 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.681e+04 | 1.32e+04 | 27.3 | cliffs_delta | 0.900 | 1.20e-06 | 4.54e-05 | True |
| c vs b | tsch | 3 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 153.8 | 116.2 | 32.3 | cliffs_delta | 0.900 | 1.19e-06 | 4.54e-05 | True |
| c vs b | tsch | 3 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 16.68 | 10.75 | 55.2 | cliffs_delta | 0.935 | 4.54e-07 | 1.82e-05 | True |
| b vs a | tsch | 3 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| b vs a | tsch | 3 | 0.85 | lat_ms | mann_whitney_u | 20 | 20 | 2.66e+04 | 4.658e+04 | -42.9 | cliffs_delta | -0.915 | 7.95e-07 | 3.10e-05 | True |
| b vs a | tsch | 3 | 0.85 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.32e+04 | 2.596e+04 | -49.2 | cliffs_delta | -1.000 | 6.79e-08 | 7.30e-06 | True |
| b vs a | tsch | 3 | 0.85 | frames_tx_net | mann_whitney_u | 20 | 20 | 116.2 | 220.1 | -47.2 | cliffs_delta | -1.000 | 6.78e-08 | 7.30e-06 | True |
| b vs a | tsch | 3 | 0.85 | e_total_mj | mann_whitney_u | 20 | 20 | 10.75 | 21.7 | -50.5 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | tsch | 3 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | tsch | 3 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 9510 | 2.401e+04 | -60.4 | cliffs_delta | -1.000 | 6.78e-08 | 7.30e-06 | True |
| c vs a | tsch | 3 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.634e+04 | 2.612e+04 | -37.4 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | tsch | 3 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 148.6 | 222.2 | -33.1 | cliffs_delta | -1.000 | 6.46e-08 | 7.30e-06 | True |
| c vs a | tsch | 3 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 13.17 | 16.76 | -21.4 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | tsch | 3 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs b | tsch | 3 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 9510 | 1.531e+04 | -37.9 | cliffs_delta | -1.000 | 6.77e-08 | 7.30e-06 | True |
| c vs b | tsch | 3 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.634e+04 | 1.332e+04 | 22.7 | cliffs_delta | 1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs b | tsch | 3 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 148.6 | 117.9 | 26.0 | cliffs_delta | 1.000 | 6.47e-08 | 7.30e-06 | True |
| c vs b | tsch | 3 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 13.17 | 8.307 | 58.5 | cliffs_delta | 1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | tsch | 3 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 100 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| b vs a | tsch | 3 | 1.00 | lat_ms | mann_whitney_u | 20 | 20 | 1.531e+04 | 2.401e+04 | -36.3 | cliffs_delta | -1.000 | 6.79e-08 | 7.30e-06 | True |
| b vs a | tsch | 3 | 1.00 | bytes_tx_net | mann_whitney_u | 20 | 20 | 1.332e+04 | 2.612e+04 | -49.0 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| b vs a | tsch | 3 | 1.00 | frames_tx_net | mann_whitney_u | 20 | 20 | 117.9 | 222.2 | -46.9 | cliffs_delta | -1.000 | 6.52e-08 | 7.30e-06 | True |
| b vs a | tsch | 3 | 1.00 | e_total_mj | mann_whitney_u | 20 | 20 | 8.307 | 16.76 | -50.4 | cliffs_delta | -1.000 | 6.80e-08 | 7.30e-06 | True |
| c vs a | tsch | 5 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 0 | – | risk_diff_pp | 100.000 | 1.45e-11 | 1.94e-09 | True |
| c vs b | tsch | 5 | 0.85 | hsr | fisher_exact | 20 | 20 | 100 | 0 | – | risk_diff_pp | 100.000 | 1.45e-11 | 1.94e-09 | True |
| b vs a | tsch | 5 | 0.85 | hsr | fisher_exact | 20 | 20 | 0 | 0 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| c vs a | tsch | 5 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 0 | – | risk_diff_pp | 100.000 | 1.45e-11 | 1.94e-09 | True |
| c vs b | tsch | 5 | 1.00 | hsr | fisher_exact | 20 | 20 | 100 | 0 | – | risk_diff_pp | 100.000 | 1.45e-11 | 1.94e-09 | True |
| b vs a | tsch | 5 | 1.00 | hsr | fisher_exact | 20 | 20 | 0 | 0 | – | risk_diff_pp | 0.000 | 1.00e+00 | 1.00e+00 | False |
| d adaptive vs fixed1024 (all) | csma | 3 | – | e_total_mj | wilcoxon_signed_rank | 300 | 300 | 29.87 | 32.58 | -9.7 | rank_biserial | -0.999 | 2.89e-19 | 3.99e-17 | True |
| d adaptive vs fixed1024 (lowered) | csma | 3 | – | e_total_mj | wilcoxon_signed_rank | 107 | 107 | 26.89 | 34.9 | -25.4 | rank_biserial | -0.999 | 2.89e-19 | 3.99e-17 | True |
| d adaptive vs fixed1024 (all) | csma | 3 | – | e_radio_mj | wilcoxon_signed_rank | 300 | 300 | 29.18 | 31.83 | -9.7 | rank_biserial | -0.999 | 2.97e-19 | 4.04e-17 | True |
| d adaptive vs fixed1024 (lowered) | csma | 3 | – | e_radio_mj | wilcoxon_signed_rank | 107 | 107 | 26.32 | 34.15 | -25.3 | rank_biserial | -0.999 | 2.97e-19 | 4.04e-17 | True |
| d adaptive vs fixed1024 (all) | csma | 3 | – | e_crypto_mj | wilcoxon_signed_rank | 300 | 300 | 0.7508 | 0.7508 | -10.7 | rank_biserial | -1.000 | 1.17e-20 | 1.66e-18 | True |
| d adaptive vs fixed1024 (lowered) | csma | 3 | – | e_crypto_mj | wilcoxon_signed_rank | 107 | 107 | 0.5733 | 0.7508 | -30.1 | rank_biserial | -1.000 | 1.17e-20 | 1.66e-18 | True |
| d adaptive vs fixed1024 (all) | csma | 3 | – | lat_ms | wilcoxon_signed_rank | 300 | 300 | 5045 | 5390 | -7.3 | rank_biserial | -0.711 | 1.71e-10 | 2.15e-08 | True |
| d adaptive vs fixed1024 (lowered) | csma | 3 | – | lat_ms | wilcoxon_signed_rank | 107 | 107 | 4684 | 5733 | -19.1 | rank_biserial | -0.711 | 1.71e-10 | 2.15e-08 | True |
| d adaptive vs fixed1024 (all) | csma | 3 | – | bytes_tx_net | wilcoxon_signed_rank | 300 | 300 | 2.426e+04 | 2.513e+04 | -8.6 | rank_biserial | -1.000 | 2.81e-19 | 3.93e-17 | True |
| d adaptive vs fixed1024 (lowered) | csma | 3 | – | bytes_tx_net | wilcoxon_signed_rank | 107 | 107 | 1.93e+04 | 2.486e+04 | -24.3 | rank_biserial | -1.000 | 2.81e-19 | 3.93e-17 | True |

## Table B - Stock QUEUEBUF_CONF_NUM = 8, 1 hop, PRR 1.0

| System | MAC | Buffers | Runs | HSR % |
|---|---|---|---|---|
| baseline_sig | csma | stock | 5 | 0 |
| baseline_sig | tsch | stock | 5 | 0 |
| full_adaptive | csma | fair | 5 | 100 |
| full_adaptive | tsch | fair | 5 | 100 |
| kem_auth_pqfrag | csma | fair | 5 | 100 |
| kem_auth_pqfrag | tsch | fair | 5 | 100 |
| kem_auth_raw | csma | stock | 5 | 0 |
| kem_auth_raw | tsch | stock | 5 | 0 |

## Table C1 - Active downgrade attack (full_adaptive, 3 hops)

| scenario | mac | runs | established | downgrades | downgrade_rate_pct | downgrade_ci_hi_pct | forged_rejects | tampered_m1 | rejects_ignored | restarts | median_lat_ms |
|---|---|---|---|---|---|---|---|---|---|---|---|
| atk_both | csma | 20 | 20 | 0 | 0 | 16.1 | 40 | 20 | 40 | 20 | 27654 |
| atk_both | tsch | 20 | 20 | 0 | 0 | 16.1 | 40 | 20 | 40 | 20 | 145995 |
| atk_reject | csma | 20 | 20 | 0 | 0 | 16.1 | 20 | 0 | 20 | 0 | 5826 |
| atk_reject | tsch | 20 | 20 | 0 | 0 | 16.1 | 20 | 0 | 20 | 0 | 16468 |
| atk_tamper | csma | 20 | 20 | 0 | 0 | 16.1 | 0 | 20 | 0 | 20 | 28100 |
| atk_tamper | tsch | 20 | 20 | 0 | 0 | 16.1 | 0 | 20 | 0 | 20 | 139324 |

## Table C2 - Adaptive controller vs fixed ML-KEM-1024 (CSMA, 3 hops)

| scenario | handshakes | established | hsr | e_total_mj_mean | e_total_hi_mj_mean | e_per_run_mj_mean | lat_ms_median | share_1024 | share_768 | share_512 | lifetime_gain_pct |
|---|---|---|---|---|---|---|---|---|---|---|---|
| adapt | 300 | 300 | 100.0 | 29.79 | 29.92 | 446.8 | 5045 | 64.3 | 22.0 | 13.7 | 10.8 |
| fixed1024 | 300 | 300 | 100.0 | 33.00 | 33.15 | 495.0 | 5390 | 100.0 | 0.0 | 0.0 | 0.0 |

## Table D - Phase 1 success criteria

| Criterion | Measured | Met |
|---|---|---|
| #1 HSR gain >= 20 pp at 5 hops, PRR 0.85 (csma) | c-a +100 pp, c-b +100 pp | True |
| #1 p95 latency reduction >= 30 % at 5 hops, PRR 0.85 (csma) | baseline never succeeded | n/a (baseline HSR 0) |
| #1 energy reduction >= 30 % at 5 hops, PRR 0.85 (csma) | baseline never succeeded | n/a (baseline HSR 0) |
| #1 HSR gain >= 20 pp at 5 hops, PRR 0.85 (tsch) | c-a +100 pp, c-b +100 pp | True |
| #1 p95 latency reduction >= 30 % at 5 hops, PRR 0.85 (tsch) | baseline never succeeded | n/a (baseline HSR 0) |
| #1 energy reduction >= 30 % at 5 hops, PRR 0.85 (tsch) | baseline never succeeded | n/a (baseline HSR 0) |
| #2 >= 40 % fewer bytes on air than ML-KEM + ML-DSA (b vs a) | -48.2 .. -51.4 % over 8 cells where (a) succeeds | True |
| #2 >= 30 % less energy per handshake (b vs a) | -49.4 .. -56.1 % (eps = 0.2: -49.6 .. -57.2 %) | True |
| (info, #2 metric) >= 40 % fewer bytes on air than ML-KEM + ML-DSA (c vs a) | -36.9 .. -41.9 % over 8 cells where (a) succeeds | False |
| (info, #2 metric) >= 30 % less energy per handshake (c vs a) | -21.3 .. -38.4 % (eps = 0.2: -22.0 .. -40.0 %) | False |
| #2 all security lemmas proven | 19/19 verified (Phase 3) | True |
| #3 >= 15 % longer lifetime than fixed Level 3 (handshake energy) | +10.8 % (whole 15-handshake trace) | False |
| #3 >= 15 % longer lifetime, low-budget regime only (handshakes the controller lowered) | +34.1 % (energy -25.4 %) | True |
| #3 zero successful downgrades in all attack runs | 0/120 | True |
