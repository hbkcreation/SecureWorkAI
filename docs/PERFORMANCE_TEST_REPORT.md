# D60-G desktop measurements

Measured once on the Windows development machine, Python 3.14.4 in the existing environment, offscreen Qt, temporary local SQLite database and synthetic administrator. No allocation tracing. Repeat from the root with

```powershell
.\.venv\Scripts\python.exe -c "import runpy; runpy.run_path('tests/benchmark_desktop.py',run_name='__main__')"
```

| Sequential operation | Wall time in ms |
|---|---:|
| 100 individual event saves | 2200.96 |
| 10 alert creations | 316.65 |
| Event text search | 22.82 |
| Events offset 50 | 23.67 |
| 10 reads and 10 writes across four threads | 407.79 |
| 500 queued flows, including drain | 174.12 |
| 643072 byte backup | 78.73 |
| Verification | 63.82 |
| Retention preview | 33.02 |
| Database overview including worker | 114.11 |
| Idle panel shutdown | 1.17 |

The 5 ms Qt timer fired 23 times during overview loading. RSS grew 3.83 MiB across the run. This includes Qt and allocator effects. The flow queue held up to 500 with batches of 100, zero drops observed. The separate rule queue holds 1024. Exhaustion can lose telemetry. Check counters and logs. Detection persistence precedes SMTP to prevent history racing the alert. Qualified model writes remain synchronous in the processing worker because current live features cannot qualify. Per-event validation and disk commits are measurable costs. Re-test busy shutdown, long sessions, large retention sets, slow disks and independent repetitions before sizing a deployment. These are small-sample measurements taken before the last idle timer and audit adjustments.
