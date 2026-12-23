# Time64 source-control integration checkpoint

This checkpoint retains two completed source-control cohorts while preserving the six-component public runner introduced by `aa38ee7cc28f44b77dd71501735c70e131451fc2`. Its publication parent also includes the separate QEMU-recovery evidence in `64ab315a1ef9661d27de03e0bfc04f468ae482f4`.

| Cohort | Completed result | Complete retained evidence |
| --- | --- | --- |
| R6 static admission on the five-component `23f906bb` runner | 19 tests; 15 explicit inputs unchanged; exit 0 | [Source R6](source-r6/README.md): 42 original files, 43 archive members, 1,123,992 original payload bytes |
| R4 readonly-alias source integration on frozen R5 | 35 tests; all 24 previous tests preserved; 109 source files unchanged; exit 0 | [Alias R4](../native-linux-time64-readonly-alias-v1-20261222/public-r5-source-controls-r4/README.md): 424 archive members, 11,098,447 original payload bytes |

Both cohorts retain their exact inputs, command requests, authoritative process outcomes, complete output streams and whole-file inverse comparisons. Archive readback checks every retained file's complete bytes and POSIX mode. These source-control jobs performed no compiler, decoder, gate-machine-code, subject-library load, subject call or guest execution.

The source candidates are retained inside their evidence archives. This commit adds evidence files only. It does not replace the current six-component runner, the protected-predicate runner, the original bool ABI, Make targets, workflow matrix or any component implementation. The R6 five-component stage never began; its results are not attributed to the later six-component code. The R4 native alias campaign also remains pending on the final combined source cohort.

The next source integration carries the static admission fix forward onto the complete six-component runner, admits exactly the five already-published jiffies64 bool signatures, and preserves the existing scalar alignment and Linux-source lock checks. The protected-predicate evidence path also needs the exact `ld` and `nm` inputs read by static-link verification. Those changes require their own source inventory, controls and execution records.

The earlier three-component static builds, 13,382 native calls and 13,382 saved observations remain attributed to their frozen source cohort in [execution R2](execution-r2/README.md). This checkpoint adds no new native-call credit and promotes no whole-Linux gate. Full Linux acceptance remains HOLD.
