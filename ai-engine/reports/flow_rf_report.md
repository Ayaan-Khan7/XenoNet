# Flow classifier (Random Forest) – evaluation report

Trained 2026-12-20T11:11:32+00:00 on CIC-IDS2017 (MachineLearningCSV); 595,185 train / 148,797 test rows.
Features: 42 (excluded: destination_port).

**Macro F1 0.9589** · weighted F1 0.9982 · accuracy 0.9982

> Scores are on held-out CIC-IDS2017 data (lab network). Accuracy on traffic measured by the XenoNet agent is unverified until the Milestone 6 cross-domain evaluation.

| Class | Precision | Recall | F1 | Test rows |
|---|---|---|---|---|
| BENIGN | 0.998 | 0.998 | 0.998 | 80,000 |
| Bot | 0.897 | 0.980 | 0.936 | 390 |
| BruteForce | 0.996 | 0.996 | 0.996 | 1,830 |
| DDoS | 1.000 | 1.000 | 1.000 | 24,000 |
| DoS | 0.998 | 0.997 | 0.997 | 24,000 |
| Heartbleed | 1.000 | 1.000 | 1.000 | 2 |
| Infiltration | 1.000 | 0.571 | 0.727 | 7 |
| PortScan | 0.998 | 0.999 | 0.999 | 18,139 |
| WebAttack | 0.993 | 0.960 | 0.976 | 429 |

## Confusion matrix (rows = true, columns = predicted)

| | BENIGN | Bot | BruteForce | DDoS | DoS | Heartbleed | Infiltration | PortScan | WebAttack |
|---|---|---|---|---|---|---|---|---|---|
| **BENIGN** | 79,862 | 44 | 8 | 4 | 50 | 0 | 0 | 31 | 1 |
| **Bot** | 8 | 382 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **BruteForce** | 6 | 0 | 1,823 | 0 | 1 | 0 | 0 | 0 | 0 |
| **DDoS** | 12 | 0 | 0 | 23,988 | 0 | 0 | 0 | 0 | 0 |
| **DoS** | 77 | 0 | 0 | 0 | 23,923 | 0 | 0 | 0 | 0 |
| **Heartbleed** | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| **Infiltration** | 3 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 |
| **PortScan** | 6 | 0 | 0 | 0 | 5 | 0 | 0 | 18,126 | 2 |
| **WebAttack** | 17 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 412 |

## Top 10 features by importance

1. `init_win_bytes_bwd` – 0.074
2. `total_fwd_bytes` – 0.069
3. `fwd_pkt_len_max` – 0.053
4. `pkt_len_mean` – 0.051
5. `bwd_pkt_len_mean` – 0.050
6. `pkt_len_max` – 0.049
7. `total_bwd_bytes` – 0.047
8. `fwd_pkt_len_mean` – 0.045
9. `total_bwd_packets` – 0.045
10. `bwd_pkt_len_max` – 0.041
