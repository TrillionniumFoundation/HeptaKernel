# Complete main186 runtime87 CI result

**Observed result: SUCCESS for this exact source and run.** The full 71-target matrix, the subsequent positional-provider gate, final coordinated-runtime receipt and artifact upload all completed successfully. This record adds no execution and does not relabel the run as a later main revision or a runtime98 result.

## Identity

| Item | Observed value |
| --- | --- |
| Source | [186f95939a37f129497d0369aee9e545f5a87870](https://github.com/TrillionniumFoundation/HeptaKernel/commit/186f95939a37f129497d0369aee9e545f5a87870) |
| Source tree | 61748268c8621dca66a73f2c6478c27af15bb4ea |
| Actions run | [49350309322](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309322) |
| Job | [151869478390](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309322/job/151869478390) |
| Job interval, UTC | 2026-12-14 17:59:41 through 20:05:36 |
| Matrix interval, UTC | 18:08:43 through 20:02:19 |
| Matrix targets | 71 unique targets; exact workflow order equals the logged make invocation |
| Complete raw job log | 281,638 UTF-8 bytes; SHA256 687618f9d369bd2bddf8bb8212283f82364ebc66a059e03db517b8b0a14f14b7 |
| Parsed JSON observations | 141; preserved separately without summing repeated reports |

The matrix step took 113 minutes 36 seconds. The full job took 125 minutes 55 seconds. The PIO gate completed at 20:02:27 UTC, followed by the final receipt. The upload completed before job cleanup. The full log has no Actions error marker or uncaught Python traceback.

## Exact final runtime receipt

The original printed receipt is retained in ci-receipt.json and tied to its raw log line in summary.json. It reports:

- 87 linked native objects, preserving 86 predecessor objects and the 64-object VM dependency scope.
- 406 declared runtime source inputs in the built report.
- A 2,428,000-byte runtime image with SHA256 d76c78aba7e085125d89c64ae3cf592641620a7225e207f2337d77f6c9e37f8f.
- Build-report SHA256 f6aab16fa4ff761c3d51b398c1b872a6a57fcd4f1298950a4523e2d32515f0e5.
- Required boot stack 65,056 bytes within the existing 65,536-byte allocation. The minimum capacity multiple remains 3 and the additional reserve remains 4,096 bytes.
- Anonymous-start ordinary host coverage: 107 original coordinator calls, 96 observed controlled imports, 11 controlled shape refusals, 16 compiled normal-return controls, and 71 binding controls. Privileged provider calls and guest executions for that host campaign remain zero.
- Paging-start ordinary host coverage: 201 original coordinator calls, including 83 admitted original-provider calls, 96 observed controlled imports and 11 refusals in each graph; 17 compiled normal-return controls and 62 binding controls. Its host campaign likewise adds no guest executions.

These are separate campaign scopes. The observed JSON inventory retains other original host and guest results, including the readonly/process, memory, anonymous VM, metadata, vectored IO and ioctl gates. Existing guest observations are not converted into extra host calls or vice versa, and repeated printed values are not treated as new executions.

## Artifacts

| Artifact | ZIP bytes | Reported SHA256 |
| --- | ---: | --- |
| [16805195478: complete native runtime artifacts](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309322/artifacts/16805195478) | 873,862,664 | 79490228377fbc6dcce3988999da94a597680d916280892672f5abaf787f67d3 |
| [16792880455: qualified QEMU replay](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309322/artifacts/16792880455) | 24,527,040 | c33943b5edde58d5c0ce81d468c4a67457b8452e70b3d454343c57d62f14ac8d |

GitHub's artifact metadata agrees with the complete upload log for both IDs, sizes and digests. This evidence collection did not download or independently hash either ZIP. The retained API response includes expiration metadata; these Actions ZIPs remain subject to their configured retention policy.

## Contents and limits

The directory retains the complete decoded job log, original run/jobs/artifact API responses, source commit, exact printed receipt, all 141 parsed JSON observations with source line ranges and printed-JSON hashes, the 71-target matrix, selected source bindings and the exact workflow text encoded in JSON. manifest.json hashes every other retained file.

source-bindings.json binds seven source-context files. It does not claim an independent readback of all 406 files from the runtime artifact. Their count and the build-report/image hashes are observations from the successful original CI assertions.

This is the completed runtime87 campaign at source186. It is not a claim that every unrelated workflow at that revision passed: the separately documented source186 compact-profile failure remains its own result. It is not a qualification of the runtime98 branch, a replacement for later integration validation, or proof of the entire Linux feature set. The final CI receipt still says full_linux_acceptance=HOLD and full_hia_rewrite_complete=false. Evidence collection itself executed zero repository programs, native subjects or guests.
