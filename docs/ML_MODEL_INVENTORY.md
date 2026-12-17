# Desktop ML asset inventory

Local SHA-256 inventory of the preserved assets. Only two desktop model binaries were found. No standalone encoders, scalers or feature-selection binaries were found. NSL-KDD metrics and the tuning, ensemble, leakage and comparison JSONs are historical results. They do not supply additional deployable classifiers.

| Relative file | Bytes | SHA-256 |
|---|---:|---|
| CSV Files/NUSW-NB15_GT.csv | 86426111 | 6d27542cb6457db599e0a78274ac141fec0296531f00ac5569551a276c5ab1a8 |
| CSV Files/NUSW-NB15_features.csv | 4044 | c55f19cceebb6360dc50f44f8a5f246ccefbcf8a6c604ac1ad46e643869cafce |
| CSV Files/The UNSW-NB15 description.pdf | 189112 | 20784d87509db0185b5d816f01a4ea04e60be180798e2d38cabb500f6dd13999 |
| CSV Files/Training and Testing Sets/UNSW_NB15_testing-set.csv | 15380800 | 734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559 |
| CSV Files/Training and Testing Sets/UNSW_NB15_training-set.csv | 32293018 | bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa |
| CSV Files/UNSW-NB15_1.csv | 168979718 | 7d851bbeabd27894ce39c8e78835c73341fc946652fb7743b9eff193b55eb511 |
| CSV Files/UNSW-NB15_2.csv | 165221021 | 6130ad02873cc6069ae695cf2844f2e8c2e9a9a1b7532dd82ab8f202757cacf8 |
| CSV Files/UNSW-NB15_3.csv | 154588103 | ae990a96c3dfcd425ce2801aadb1727a34d5e0ae6d8215dbcdae60dedfaef640 |
| CSV Files/UNSW-NB15_4.csv | 97588754 | cdf563692d51d405541dd659ddcdad9fa01f001f05fe9fc4b67f00ca12fbc96a |
| CSV Files/UNSW-NB15_LIST_EVENTS.csv | 4639 | 5b40f8128e2c87e691157c76debde04c328b0eb66bab97f1e7e17625f84497f2 |
| dataset/NUSW-NB15_features.csv | 4044 | c55f19cceebb6360dc50f44f8a5f246ccefbcf8a6c604ac1ad46e643869cafce |
| dataset/The UNSW-NB15 description.pdf | 189112 | 20784d87509db0185b5d816f01a4ea04e60be180798e2d38cabb500f6dd13999 |
| dataset/UNSW_NB15_testing-set.csv | 15380800 | 734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559 |
| dataset/UNSW_NB15_training-set.csv | 32293018 | bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa |
| models/comparison/comparison_metrics.json | 13947 | 24011936d0dbfcf04ab6143eca77a221fe80ccd24158317ec38eae8b59c58aa0 |
| models/comparison/ensemble_run/comparison_metrics.json | 7323 | 04fa8c000ec75c22d5803f8f39241e823d7cdad4bf581430fe410c3f4fe44691 |
| models/comparison/leakage_aware/metrics.json | 4528 | 2db9a16042d1989ece363921137db3b9e0befdb5519692d1dde7123681221410 |
| models/comparison/rf_tuning/test_comparison.json | 2702 | ff426bcfff4cae694b23f1e040b1644c0fd9744d4589ab366543a78216bfc922 |
| models/comparison/rf_tuning/tuning_results.json | 5323 | ae50828785d04c7e8e64d8464189ed0955b616f9ed46651bcafd57212c358ac9 |
| models/comparison/stacking_run/comparison_metrics.json | 7031 | 52cc554876bfe5b0b9ca588e8b79bedada2cf8bce204c806c96e6c7611f0ee6c |
| models/live_synthetic_report.json | 1065 | 7dfe0f0970b884f2f58b99934d18486f255616c02df77c734cc28d3707112d71 |
| models/live_synthetic_rf.joblib | 30767 | 3d42b4fec3c8c0a099a1039c287b4d86dfa72eb63e11513bbf1b08ff03225c54 |
| models/nslkdd_metrics.json | 4213 | 87d4bc511d4252755e9ab3da85c550c30aeff6087cfd204d869eb0c177596701 |
| models/securework_ids.joblib | 48171659 | 5c1b3dd1db6c4a769a80ee0d53fe6d8c476ef404175d253170453307f06682b3 |
| models/training_metadata.json | 3551 | 4a688523dea9bdf559939d2fed30ba6332e78a686b4ce10f4e12aa50b4f617ba |

The 42-feature UNSW model is a scikit-learn Pipeline with a fitted ColumnTransformer and a 100-tree RandomForestClassifier. The synthetic 12-input bundle contains an 80-tree RandomForestClassifier, feature list and fitted labels. Training code is in app/ml/train.py, preprocessor.py and live_synthetic.py. Data validation and evaluation are in data_loader.py, evaluate.py, offline_demo.py and review.py. Live candidates originate in app/security/flow_aggregator.py and are checked in feature_compatibility.py. See comparison.py, leakage_evaluation.py, tune_random_forest.py and evaluate_tuned_rf.py for separate experiments.

Python 3.14.4, scikit-learn 1.9.1, joblib 1.6.0, pandas 3.0.6 and numpy 2.5.3 were used. The local training scripts, associated metadata, project history and matching baseline artifacts establish project provenance for this evaluation. Digests bind subsequent loads to these bytes. They do not certify third-party files or grant redistribution rights.
