# Neutral native prelink64 / prelink192 scaling

Actual metadata gate engineering benchmark, using the exact prior neutral chain and dense fixture archives from the native prelink192 qualification (all object hashes bound to the original complete receipt). No input fixture source compilation, candidate object link, candidate execution or real kernel activity. The only loaded code is the pinned metadata parser gate. Both independent profiles use their original fixed limits and exact source/object/text pins. Four subprocesses each cold-build both gates; paired profile order is AB/BA, with paired randomized/reversed case order. The guarded transport creates fresh protected mappings for every call. We record native ABI-call wall/CPU time separately from guarded end-to-end wall time. All 96 calls returned success with fully checked order/output/workspace oracle, read-only input, and all canaries. Matched workloads have exactly equal normalized output (only validated zero padding differs) and stable full workspace digests within each profile through all four processes.

Medians in ms of native ABI-call wall time (four observations per cell):

| Case | Objects / records | 64 | 192 |
|---|---:|---:|---:|
| Forward chain | 16 / 31 | 1.372 | 1.430 |
| Forward chain | 32 / 63 | 4.766 | 4.745 |
| Forward chain | 64 / 127 | 14.424 | 15.567 |
| Forward chain | 128 / 255 | capacity excluded | 54.555 |
| Forward chain | 192 / 383 | capacity excluded | 113.573 |
| Reverse chain | 16 / 31 | 1.714 | 1.627 |
| Reverse chain | 32 / 63 | 5.931 | 6.051 |
| Reverse chain | 64 / 127 | 30.043 | 30.561 |
| Reverse chain | 128 / 255 | capacity excluded | 163.479 |
| Reverse chain | 192 / 383 | capacity excluded | 511.476 |
| Dense independent | 16 / 96 | 9.603 | 9.991 |
| Dense independent | 32 / 192 | 39.078 | 35.050 |
| Dense independent | 64 / 384 | 138.949 | 142.128 |
| Dense independent | 128 / 704 | capacity excluded | 467.979 |
| Dense independent | 192 / 1024 | capacity excluded | 1001.634 |

64 workspace/output remain 65536/576 bytes; 192 doubles workspace to 131072 and output to 1600 bytes, while preserving the 1024 record ceiling and 16MiB/1MiB total/single input limits. The 192 profile enables larger metadata collections, but is not established as uniformly faster. On the matched workloads individual paired wall ratios vary, so do not infer a performance SLA or systematic speedup on this shared machine. Reverse chain scaling is particularly sensitive to input order; dense records near the exact ceiling take about one second here. Rows beyond capacity were not submitted to old64 in these timed observations; its original actual refusal gate remains unchanged and previously qualified. No new source or profile change, no giant274, no production acceptance.

Raw per-call timings, full exact digests, process order and per-arm min/max/medians are in the split receipt, reassembled with `reconstruct.py`. `run.py WORKSPACE OUTPUT` reproduces the benchmark using the existing exact neutral qualification fixture archives, not arbitrary inputs.
