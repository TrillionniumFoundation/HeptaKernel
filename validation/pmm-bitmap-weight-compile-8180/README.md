# Packed bitmap weight and PMM consumer: original compilation

The two HIA sources committed in `7bf6a68d635108937412fe4c67e75de3c1e21c87` were each compiled twice by the pinned original compiler, using the frozen driver and requests in `9d304ac468cbb7fca23de255d3b9005dd6369634`. The unique execution exited 0. Both complete object pairs are byte-identical; all four compiler stderr streams are empty.

| Component | Object bytes | Text bytes | HIA metadata bytes |
| --- | ---: | ---: | ---: |
| Exact-byte packed bitmap weight | 3,728 | 2,233 | 672 |
| PMM integrity consumer using packed weight | 8,088 | 5,774 | 1,312 |

The original canonical-object reader accepted both full objects and their metadata. All fixed source and helper inputs were reread after compilation. The archive preserves all 25 original files, including every compiler stdout/stderr, command record and the complete report. Its gzip is 187,320 bytes; the complete physical charge, including the archived task files, receipt, archive and pinned Python executable, is 7,938,942 bytes against a 134,217,728-byte limit. The canonical base64 copy decodes to the same gzip bytes.

The independent source review is under `../pmm-bitmap-weight-independent-source-review-8180/`. It checks the exact two PMM source changes, the full u32 extent argument, all 65,536 PMM size identities and preservation of bitmap-error precedence over free-count mismatch.

This checkpoint qualifies the original compilation and canonical objects. It contains zero native-linker, native-test or guest calls. The six-object PMM graph, existing 608-case differential fixture, exact-byte guard placements and active-kernel integration still require their own observed results. Whole Linux replacement remains open.
