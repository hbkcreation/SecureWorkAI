# D65 measurements

Windows 11 build 26300 AMD64, Family 25 Model 68, 16 logical CPUs and 15.8 GiB usable RAM. Python 3.14.4 in the existing environment. Local temporary SQLite DELETE journal, Qt offscreen, no allocation tracing. Individual observations, not sustained service guarantees.

| Integrated synthetic desktop | Value |
|---|---:|
| Fresh provisioning | 164.21 ms |
| Application construction through login display after imports | 76.49 ms |
| Login handler through dashboard | 638.13 ms |
| Logout, worker wait and shutdown | 158.99 ms |
| Workflow elapsed | 6.164 s |
| Process CPU | 8.500 s |
| Single-core equivalent utilization | 137.9% |
| Final resident memory | 284.79 MiB |

CPU time includes parallel fixture training, so it exceeds one core. Reproduce from the root with SW_MEASURE=1 in the environment and unittest discovery using pattern test_complete_desktop.py. The measurement excludes the interpreter startup cost. In an additional run with attached assets, imports and theme initialization took 3.382 s, login display 102 ms, sign-in to visible dashboard 1.264 s, full GUI evaluation 5.256 s, and shutdown plus temporary cleanup 109 ms. The earlier isolated primary predict batch took 0.575144 s for 82,332 rows. The GUI also checks hashes, parses and evaluates.

| Desktop benchmark | Wall time in ms |
|---|---:|
| 100 event inserts | 2188.65 |
| 10 alert creations | 284.58 |
| Search and second page | 23.04 and 21.45 |
| 20 mixed operations across four workers | 373.84 |
| 500 flows including drain | 156.34 |
| Backup of 643072 bytes | 76.58 |
| Verification | 60.28 |
| Retention preview | 29.53 |
| Panel load | 107.96 |
| Idle panel shutdown | 0.95 |

The 5 ms timer fired 21 times during the load. Resident memory rose by 5.34 MiB. See tests/benchmark_desktop.py and PERFORMANCE_TEST_REPORT.md for the runpy command. Large databases and saturated queues need longer trials.
