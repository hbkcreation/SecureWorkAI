# D65 verification

Windows CPython 3.14.4. All five commands below exited zero. No ResourceWarning appeared. Git emitted line-ending notices. The sole existing skip was test_symlinked_output_or_deletion_target_is_rejected because Windows denied symbolic link creation with error 1314.

```powershell
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m compileall -q app tests
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -W always::ResourceWarning -m unittest discover -s tests
git diff --check
```

| Run | Total | Pass | Fail | Error | Skip | Seconds |
|---|---:|---:|---:|---:|---:|---:|
| D61 |309|308|0|0|1|100.833|
| D62 |311|310|0|0|1|95.989|
| D63 |313|312|0|0|1|94.552|
| D64 |316|315|0|0|1|98.068|
| D65 verbose |317|316|0|0|1|117.165|
| D65 warnings |317|316|0|0|1|114.271|

Focused runs overlap discovery. The new integrated test passed individually in 6.192 seconds. Post-test private hashes matched all 30 preserved files, including the D60 ZIP, credentials, database, snapshot material, original models and datasets. No dependency or compilation errors. See D65_FINAL_INTEGRATION_REPORT.md, FINAL_APPLICATION_SECURITY_REPORT.md and FINAL_APPLICATION_PERFORMANCE_REPORT.md.
