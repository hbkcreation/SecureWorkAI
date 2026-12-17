# Desktop regression results

Independent Windows discovery using the existing Python 3.14.4 virtual environment. Passes exclude the one skip. Each row represents a separate run.

| Stage | Run | Passed | Skipped | Failures | Errors | Seconds |
|---|---:|---:|---:|---:|---:|---:|
| Baseline | 289 | 288 | 1 | 0 | 0 | - |
| D60-E | 295 | 294 | 1 | 0 | 0 | 72.157 |
| D60-F | 299 | 298 | 1 | 0 | 0 | 80.246 |
| D60-G verbose | 303 | 302 | 1 | 0 | 0 | 91.918 |
| D60-G ResourceWarning | 303 | 302 | 1 | 0 | 0 | 88.331 |
| D60-H verbose | 308 | 307 | 1 | 0 | 0 | 86.790 |
| D60-H ResourceWarning | 308 | 307 | 1 | 0 | 0 | 78.723 |

The existing test_symlinked_output_or_deletion_target_is_rejected was skipped because Windows denied link creation with error 1314. No other skips. No ResourceWarning appeared. Focused E 34, F 28, G 56, G follow-up 26 passed after the timestamp fixture correction. H focused rerun passed 26 including the independent interpreter guard. These overlap discovery. No allocation tracing was used.

```powershell
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m compileall -q app tests
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -W always::ResourceWarning -m unittest discover -s tests
git diff --check
```

All five commands exited zero. No broken dependencies or compilation problems. Git reported LF/CRLF notices only. Post-run private hashes matched for database, accounts, models and dataset. Snapshot verification passed.

## Final archive cross-check

The first extracted suite skipped two optional installer icon tests in addition to the existing privilege skip. Replaced the missing installer dependency with the installed CPython executable on Windows when needed. All seven workspace and icon tests passed without the installer. After the change, source discovery passed 307 of 308 in 85.996 seconds. The rebuilt ZIP was extracted into a new temporary root and the full suite ran with verbose output and ResourceWarning enabled. It passed 307 of 308 in 81.490 seconds. Each had only the original Windows symlink privilege skip, no failures, errors or ResourceWarning. The earlier H runs above describe verification before this test-only portability change.
