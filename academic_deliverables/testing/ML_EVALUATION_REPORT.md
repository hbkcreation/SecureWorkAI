# Re-evaluation of preserved models

Source measurements are in ml_evaluation.json. All matrices use true classes down, predicted across. Time measures one whole predict batch after loading, excluding probability and metric computation. The produced graphs are in academic_deliverables/graphs. Run scripts/evaluation_charts.py from the root to render them again.

| Classifier | Accuracy | Precision | Recall | F1 | FPR | FNR | Predict seconds |
|---|---:|---:|---:|---:|---:|---:|---:|
| UNSW-NB15, attack positive | 89.9432% | 85.9994% | 97.6286% | 91.4458% | 19.4730% | 2.3714% | 0.575144 |
| Handwritten profiles, macro | 100% | 100% | 100% | 100% | 0% | 0% | 0.043866 |

UNSW matrix in normal, attack order is [[29795,7205],[1075,44257]]. Probability-based ROC AUC is 0.984421. Sample 0 predicted Attack with class probability 0.717930. These probabilities have not been calibrated for field use. A high recall accompanies 7,205 false alarms among 37,000 normal rows.

Feature-only duplicates after the first occurrence numbered 74,301 train and 28,386 test. Pandas row hashes identified 8,541 test rows matching training features, including 296 with conflicting labels. Accuracy on the remaining 73,791 rows was 89.3862%. Hash comparison is a diagnostic with potential collisions. The original test split has been reused in experiments. Neither the overlap-filtered subset nor these repeated scores establish independent prospective performance.

Synthetic class order is normal, port_scan, dos_flood, data_exfiltration. Counts were 6000/3000/3000/3000 for training and 2000/1000/1000/1000 for test. The matrix is diagonal with 2000/1000/1000/1000 and all other entries zero. No feature duplicates or overlap were observed. FPR and FNR group all non-normal classes as attacks. No multiclass AUC is claimed. Matching hand-written profiles cannot establish generalization to genuine traffic.
