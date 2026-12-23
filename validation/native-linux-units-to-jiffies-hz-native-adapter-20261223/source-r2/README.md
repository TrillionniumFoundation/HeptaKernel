# Forward units-to-jiffies adapter: source-only records

**PASS:** one approved 16-control run; no source26/typed-interpreter rerun or machine execution.

| Stage | Actual job | Authority | Complete stdout / stderr |
|---|---|---|---|
| Preparation | `1a2a4dcd827-d253-160b2` | exit 0 | 361 B / 0 B |
| Adapter controls | `1a2a4df50a9-d253-160e9` | exit 0 | 352 B / 0 B |

The original 39 files and staged 45 files retained their bytes/modes. There are 43 functional reads, four loaded project modules and seven prepared ASTs. Inner stdout 42 B and stderr 3,389 B preserve all 16 unique OK methods and 5.407 seconds.

`source-report.json` is the original 452,023 B, SHA256 `16ed8e61a28fe2c4a1138812213ef699994e566370e705bdf8e482b64a5711c8`; wide integers were not reconstructed through JavaScript. Total reads 45 include snapshots; functional reads are separately 43.

The run retained 52,473 corpus rows, 928 literal observations and 12 pin-refusal records. Their 53,413 rows / 31,359,641 B remain at durable paths in `raw-pending-index.json`; the full archive is pending.

Command records preserve exact requests, original start/status responses, complete outer streams and inner-stream reads. Two reader lookups first tried nonexistent `tests.stdout` / `tests.stderr`; those errors are retained. The actual files `stdout.txt` / `stderr.txt` were then read successfully. This caused no producer failure or rerun.

All six candidate files are the frozen executed inputs. Earlier unexecuted control draft `716d6edee0a09d3f25ae6f9802ff75d7d5599b43` and its explicit correction remain in the review history. The qualification document adds actual results without editing the frozen design document. Native 419,784 calls remain a plan. Root alone publishes main.
