# Local dataset guide

The reviewed UNSW-NB15 CSV pair contains 175,341 training and 82,332 test rows. Training has 56,000 normal and 119,341 attack examples. Test has 37,000 normal and 45,332 attack examples. label is 0 for normal or 1 for attack. Drop id, attack_cat and label before prediction. The 42 inputs include proto, service and state as categories. Median imputation for numeric columns and most-frequent imputation plus one-hot encoding with unknown categories ignored for categorical columns are fitted on training data. The desktop review rejects invalid test values before prediction.

The larger raw CSV collection, ground truth, descriptions and duplicate copies of the official sets are retained separately. They were not combined with the evaluation partition. The 12-column synthetic experiment regenerates the exact project profiles with seed 42 and a stratified 25 percent test partition. It measures how well a classifier recognizes generator rules. It has no field validation.

## Owner-only attachment

Use a private copy of the application. Supply the original local models/securework_ids.joblib and models/live_synthetic_rf.joblib. Put UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv in dataset alongside models. Compare hashes with ML_MODEL_INVENTORY.md. Never replace the digest list to accept a download. Do not distribute these assets without permission. The portable app looks under %LOCALAPPDATA%/SecureWorkAI/Desktop for the models and dataset directories. The source app uses the project directory. Keep the files private and outside distributed builds.

## Run offline ML analysis

After adding files, reopen SecureWork AI (Portable) and sign in with IDS management permission. In Detection, choose a model under ML analysis (Random Forest) and select Run offline ML analysis. The app validates the files before scoring. The status changes from ready to running to complete. Check the first test row prediction, accuracy, F1 and false positive rate. A missing file or failed validation prevents scoring. Each successful run records an ml.offline audit entry.

The header describes offline ML only. Live ML stays disabled because 40 of the 42 UNSW inputs lack verified mappings to live capture data. The synthetic model is for generated test rows only. Neither offline run starts packet capture or generates live alerts. Rule-based detection operates independently.
