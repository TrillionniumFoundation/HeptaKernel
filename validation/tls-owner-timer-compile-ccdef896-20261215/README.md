# First dedicated timer compile-only CI result

The dedicated workflow at source `ccdef8964fe6ac91c299547a8b027953d3dda22c`
completed successfully: run 49436265143, job 152173919902, attempt 1,
2026-12-15 01:13:20-01:14:43 UTC. All job steps succeeded. Creating the earlier
branch at c0d0 did not itself establish this result; this receipt belongs
only to the actual dedicated workflow on ccdef.

## Observed result

The unchanged released kernel compiler was reproduced as
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`.
Two empty-PATH compiles produced one identical raw timer object, followed
by the exact admitted public-symbol adaptation and a sealed static link.

| Measurement | Actual CI result |
| --- | --- |
| Raw object | 14,336 bytes; SHA256 42ab19924ba31d9b7e09746ec9efa3c9204313af498269cea27d12ddedd241d7 |
| Named object SHA256 | fa2bb0c4dca4b552697606411941569185cf4404bc3b241476773cd025402de6 |
| Complete native text | 13,682 bytes; SHA256 6cc80c7bf8fe3b6125b02b6b93790cf3124cbb5320051fba19a552b38d126494 |
| Export transitive C | 5,112 bytes |
| Direct CALL peak | 5,120 bytes, including its 8-byte return |
| Required fixed capacity | 3 * 5,120 + 4,096 = 19,456 of 65,536 bytes |
| Bound current/saved source inputs | 21 |
| Artifact files reread by the CI recorder | 2,552 |
| New timer/provider calls, privileged host calls, guest boots | 0 / 0 / 0 |

The standalone bound excludes the IRQ capture, adapter, callback
publication and asynchronous nesting. It is not the complete 103-object
IRQ proof. Nonzero-GS runtime behavior, task authority, IF closure,
default syscall 158 and full runtime qualification remain false.

## Evidence custody

`job.log` is the complete decoded original GitHub job log, including its
UTF-8 BOM: 155,234 bytes, SHA256
`a0e4f967672f03d652a7fce182364334bce8c0ca851e08a4f4010ec5fa2e68f6`.
Run/jobs/artifact API JSON responses are retained. The four
`*.printed.json` files retain the exact single-line JSON payloads printed
in that log, plus their stdout newline. They are not represented as the
original pretty-printed on-disk report bytes. The CI receipt separately
records those original file identities.

Read-only independent review fetched all 21 input files at ccdef and
matched complete UTF-8 lengths, SHA256 values and Git blob IDs to the
printed receipt. The actual critical stack chain was independently
recomputed from its returned per-call graph. No repository script,
compiler, native object, decoder or guest was executed for this evidence
review. The two component summaries printed by build and readback match.

The retained GitHub artifact is 16831857216,
`native-hia-tls-timer-compile-49436265143`, 6,234,668 bytes, reported SHA256
`71a17e112ecef5af61adec124ac83319ed093d0dc67a250595cb851199fd4273`.
Its identity comes from the original artifact API and upload log. The
binary ZIP was not downloaded or executed during this review. The
original CI itself reread its complete artifact set; that statement is
kept distinct from the independent source/log review.

Original workflow:
https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49436265143

This checkpoint adds evidence only. It does not modify implementation,
compiler inputs, locks, budgets, refs or qualification scope.
