# Complete 75-target fault-publication runtime matrix

[Run 49725996948](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49725996948)
completed successfully for source `c4b0aaa99428c3dfa28b115cb0e32dfa8fa33c3f`.
Job 153180536390 started at 2026-12-16 05:23:13 UTC and completed at 06:55:55 UTC.
All 34 returned job steps completed successfully.

The exact logged Make invocation contains **75 distinct targets**. Their
ordered list equals the workflow at the tested commit. The separate
positional-provider campaign passed **9762 calls**, comparing 129334438 root
bytes. The complete target list is retained in `verification.json`.

| Bound result | Observed value |
| --- | --- |
| Native objects / preserved predecessor objects | 88 / 87 |
| Retained VM dependency objects | 64 |
| Runtime source inputs | 418 |
| ELF32 image bytes | 2432664 |
| Image SHA-256 | `d3a53829a4c3b00a2afed7db8e13185fe55cdb5701ac37f2ee9dea9b12467739` |
| Boot stack requirement / capacity | 65056 / 65536 bytes |
| Fault stack requirement / capacity | 12448 / 16384 bytes |

Both stack checks use the original three-times margin plus 4096-byte reserve.
The fault publisher host campaign passed 446 unchanged native calls and 32
compiled normal-return controls, 478 total. Transport, binding and fault-stack
checks passed. The matrix also covers the existing loader, memory admission,
PMM, ownership, mappings, usercopy, VFS, descriptors, process, timer and stop
regression targets.

## Retained evidence

The final unique printed receipt has schema
`heptakernel.coordinated-runtime-ci-receipt.v1` and status
`OBSERVED_AFTER_COMPLETE_RUNTIME_MATRIX`. `ci-receipt.json` is parsed from
that log line, not independently downloaded from an artifact.

`job-153180536390.log` preserves the exact decoded log, including its BOM:
293982 UTF-8 bytes, SHA-256
`e11fb6527abcba85d675338bbfabacad3852b0792f85d218011eb6282d353485`.

The exact fetched `workflow.yml` has Git blob
`a1e137ccdb9aa5e1bd2dcff774cdf4538446ae0e`, 29603 bytes and SHA-256
`19baa93122a2d1af3c90007a52c1edfcc85aafe52a9c7844795b211ca6a4c14e`.
`jobs.json`, `run.json` and `artifacts.json` preserve GitHub metadata.
`verification.json` records checks of source identity, step outcomes, target
equality, image identity and stack margins, with no additional guest runs.

| Artifact | ID | Reported ZIP bytes | Reported SHA-256 |
| --- | ---: | ---: | --- |
| Runtime evidence | 16971570941 | 956326593 | `3ef5ea30ac622b00b16839cbeb4fc4a823ccebf44a5c8219554ffd0d432318bd` |
| Qualified QEMU package | 16965513383 | 24522095 | `348cfbac30edd1bd2f79e28b522ee59b1adcaf67631afbc636faa71a19e247f8` |

Archive sizes and digests above are returned metadata. Neither ZIP was
downloaded, decompressed, independently hashed or replayed during retrieval.
The image and build-report identities remain exact runner observations.

## Main advancement

After verification, main was fast-forwarded with an expected-head lease from
`21f6af1ebc637aee3fd052c91fe384845c6a1808` to the exact tested source
`c4b0aaa99428c3dfa28b115cb0e32dfa8fa33c3f`, without force. A remote readback
confirmed that ref.

This closes the 75-target gate for the fault-publication runtime. Later 89- and
90-object versions have separate matrices. Heap backend activation remains
separate work. The receipt retains `full_hia_rewrite_complete = false` and
`full_linux_acceptance = HOLD`.
