# Generated result tables

Do not edit: written by `python -m netproof.ml.report`.

### Protocol A: trained on Monday's benign traffic, tested on Tuesday–Friday

| Model | PR-AUC (mean ± sd) | 95% CI (block bootstrap, seed 0) | recall @0.1% | real FPR @0.1% | recall @1% | real FPR @1% | F1 @1% | MCC @1% | accuracy @1% | FP/h @1% |
|---|---|---|---|---|---|---|---|---|---|---|
| Boxplot | 0.7471 ± 0.0000 | 0.568–0.838 | 0.85% | 0.128% | 12.43% | 1.502% | 0.214 | 0.235 | 0.733 | 561 |
| IsolationForest (own) | 0.8312 ± 0.0064 | 0.650–0.923 | 31.52% | 0.458% | 45.49% | 1.984% | 0.605 | 0.559 | 0.827 | 742 |
| IsolationForest (sklearn) | 0.8351 ± 0.0063 | 0.659–0.933 | 37.84% | 0.507% | 45.60% | 2.058% | 0.606 | 0.558 | 0.826 | 770 |
| One-Class SVM | 0.8794 ± 0.0170 | 0.753–0.937 | 20.41% | 0.266% | 62.02% | 1.857% | 0.744 | 0.691 | 0.876 | 694 |
| Autoencoder | 0.8484 ± 0.0256 | 0.674–0.902 | 11.57% | 0.410% | 54.62% | 1.930% | 0.683 | 0.632 | 0.854 | 722 |

### Protocol B, random split (optimistic; for comparison only)

| Model | PR-AUC (mean ± sd) | 95% CI (block bootstrap, seed 0) | recall @0.1% | real FPR @0.1% | recall @1% | real FPR @1% | F1 @1% | MCC @1% | accuracy @1% |
|---|---|---|---|---|---|---|---|---|---|
| LogReg | 0.9917 ± 0.0000 | 0.982–0.995 | 90.89% | 0.097% | 97.31% | 1.016% | 0.971 | 0.961 | 0.986 |
| RandomForest | 1.0000 ± 0.0000 | 1.000–1.000 | 99.98% | 0.099% | 99.99% | 0.895% | 0.986 | 0.982 | 0.993 |
| LightGBM | 1.0000 ± 0.0000 | 1.000–1.000 | 99.99% | 0.098% | 100.00% | 1.007% | 0.984 | 0.979 | 0.992 |

### Protocol B, time split

| Model | PR-AUC (mean ± sd) | 95% CI (block bootstrap, seed 0) | recall @0.1% | real FPR @0.1% | recall @1% | real FPR @1% | F1 @1% | MCC @1% | accuracy @1% |
|---|---|---|---|---|---|---|---|---|---|
| LogReg | 0.9743 ± 0.0000 | 0.940–0.995 | 0.00% | 0.000% | 96.50% | 0.562% | 0.973 | 0.965 | 0.987 |
| RandomForest | 0.9998 ± 0.0000 | 1.000–1.000 | 99.16% | 0.024% | 99.95% | 0.605% | 0.990 | 0.987 | 0.995 |
| LightGBM | 0.9999 ± 0.0000 | 0.999–1.000 | 99.48% | 0.020% | 99.90% | 0.362% | 0.994 | 0.992 | 0.997 |

### Protocol DAY: trained on Monday–Wednesday, tested on Thursday–Friday

| Model | PR-AUC (mean ± sd) | 95% CI (block bootstrap, seed 0) | recall @0.1% | real FPR @0.1% | recall @1% | real FPR @1% | F1 @1% | MCC @1% | accuracy @1% | FP/h @1% |
|---|---|---|---|---|---|---|---|---|---|---|
| LogReg | 0.6085 ± 0.0000 | 0.381–0.785 | 29.13% | 0.096% | 29.19% | 0.529% | 0.449 | 0.443 | 0.742 | 191 |
| RandomForest | 0.8947 ± 0.0091 | 0.700–0.955 | 29.24% | 0.056% | 83.12% | 1.197% | 0.897 | 0.853 | 0.932 | 432 |
| LightGBM | 0.9270 ± 0.0112 | 0.788–0.960 | 29.20% | 0.067% | 68.51% | 0.968% | 0.784 | 0.743 | 0.881 | 349 |

### Protocol C: leave one attack family out

| Held-out family | n | LogReg @0.1% | LogReg @1% | RandomForest @0.1% | RandomForest @1% | LightGBM @0.1% | LightGBM @1% |
|---|---|---|---|---|---|---|---|
| Botnet | 736 | 0.0% | 0.0% | 0.0% | 10.6% | 0.0% | 0.0% |
| DDoS | 95,144 | 0.0% | 100.0% | 98.8% | 100.0% | 99.9% | 100.0% |
| DoS GoldenEye | 7,567 | 0.0% | 24.3% | 0.2% | 90.5% | 16.5% | 61.0% |
| DoS Hulk | 158,468 | 0.0% | 14.6% | 1.1% | 100.0% | 0.2% | 89.6% |
| DoS Slowhttptest | 1,740 | 0.0% | 41.7% | 21.4% | 100.0% | 68.9% | 83.7% |
| DoS Slowloris | 3,859 | 0.0% | 53.2% | 0.0% | 99.9% | 53.3% | 68.8% |
| FTP-Patator | 3,972 | 0.0% | 0.0% | 0.0% | 94.2% | 0.0% | 96.1% |
| Heartbleed | 11 | 0.0% | 0.0% | 0.0% | 39.4% | 0.0% | 0.0% |
| Infiltration | 36 | 0.0% | 2.8% | 0.0% | 90.7% | 9.3% | 59.3% |
| Portscan | 230,833 | 0.1% | 0.1% | 0.2% | 26.1% | 0.1% | 76.3% |
| SSH-Patator | 2,961 | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| Web Attack | 104 | 0.0% | 0.0% | 0.0% | 79.5% | 0.0% | 0.3% |

### Ablation (3 seeds)

| Variant | Split / model | PR-AUC | recall @0.1% | recall @1% | FPR @1% |
|---|---|---|---|---|---|
| main | time/RandomForest | 0.9999 ± 0.0000 | 99.15% | 99.96% | 0.608% |
| main | time/LightGBM | 0.9999 ± 0.0000 | 99.47% | 99.89% | 0.364% |
| main | day/RandomForest | 0.8923 ± 0.0051 | 29.23% | 83.44% | 1.290% |
| main | day/LightGBM | 0.9167 ± 0.0026 | 29.26% | 87.87% | 1.684% |
| with_shortcuts | time/RandomForest | 0.9999 ± 0.0000 | 99.75% | 99.98% | 0.668% |
| with_shortcuts | time/LightGBM | 1.0000 ± 0.0000 | 99.92% | 99.98% | 0.634% |
| with_shortcuts | day/RandomForest | 0.9945 ± 0.0001 | 70.98% | 99.59% | 1.917% |
| with_shortcuts | day/LightGBM | 0.9618 ± 0.0254 | 29.68% | 85.07% | 1.480% |
| attempted_attack | time/RandomForest | 0.9997 ± 0.0000 | 98.31% | 99.78% | 0.673% |
| attempted_attack | time/LightGBM | 0.9999 ± 0.0000 | 99.22% | 99.81% | 0.541% |
| attempted_attack | day/RandomForest | 0.9890 ± 0.0022 | 29.94% | 99.34% | 1.089% |
| attempted_attack | day/LightGBM | 0.9898 ± 0.0014 | 30.19% | 99.45% | 1.377% |
| attempted_drop | time/RandomForest | 0.9999 ± 0.0000 | 99.04% | 99.96% | 0.648% |
| attempted_drop | time/LightGBM | 0.9999 ± 0.0000 | 99.47% | 99.95% | 0.532% |
| attempted_drop | day/RandomForest | 0.9172 ± 0.0546 | 29.28% | 87.60% | 1.158% |
| attempted_drop | day/LightGBM | 0.9288 ± 0.0018 | 29.24% | 87.32% | 1.030% |

### Deployed bundle on Thursday–Friday

| Detector | recall | precision | FPR | FP/h | Portscan | DDoS | Botnet | Web Attack | Infiltration |
|---|---|---|---|---|---|---|---|---|---|
| LightGBM | 29.17% | 99.56% | 0.072% | 26 | 0.1% | 100.0% | 0.0% | 2.9% | 47.2% |
| IsolationForest | 1.17% | 88.19% | 0.088% | 32 | 1.7% | 0.0% | 0.0% | 0.0% | 19.4% |
| FanOut | 70.43% | 98.23% | 0.712% | 257 | 99.7% | 0.0% | 0.0% | 0.0% | 0.0% |
| combined_without_fanout | 30.34% | 99.07% | 0.159% | 58 | 1.7% | 100.0% | 0.0% | 2.9% | 66.7% |
| combined | 99.56% | 98.48% | 0.862% | 311 | 99.7% | 100.0% | 0.0% | 2.9% | 66.7% |

### Tampering with the live system

| Scenario | Expected | Detected | Classification | Notes | Seconds |
|---|---|---|---|---|---|
| no tampering | False | False |  |  | 6.58 |
| triage status changed (legitimate) | False | False |  |  | 6.87 |
| severity in report changed | True | True | modified: 1 |  | 14.34 |
| same, stored hash recomputed | True | True | batch_mismatch: 540 |  | 18.63 |
| alert count in summary changed, hash recomputed | True | True | batch_mismatch: 540 |  | 10.76 |
| one report and its alert deleted | True | True | missing: 1, batch_mismatch: 539 |  | 13.94 |
| report deleted and the next renumbered | True | True | modified: 1, missing: 1, batch_mismatch: 538 |  | 13.55 |
| two reports swapped | True | True | modified: 2, batch_mismatch: 538 |  | 11.45 |
| alert row: source IP changed | True | True | row_mismatch: 1 |  | 14.55 |
| alert row: feature changed | True | True | row_mismatch: 1 |  | 10.91 |
| alert row deleted, report kept | True | True | row_mismatch: 1 |  | 7.11 |
| forged report appended | True | True |  | gap in the unanchored reports | 6.79 |
| all reports deleted | True | True | missing: 3042 |  | 3.98 |
