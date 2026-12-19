# Timer caller compiler qualification, 2026-12-18

Both the candidate build and the separate release-lock reproduction passed on
the local host. This directory preserves the full reports and exact output
archive. `summary.json` records their scope, source identity and checksums.

The local source commit is `1fe41a30777278b4c44fab8091f51aea98fb831a`, based on
published main `4ffaa776c16b9d037d685e01da283ff5336cc90d`. Every one of the 82
frozen source inputs in each run was compared with the corresponding Git blob.
These are local execution receipts; no GitHub run is credited by this evidence.

Each run reproduces four identical timer compiler executables and two identical
bridge executables. Qualification includes 105 source/producer refusal checks,
8 capacity refusals, 8 byte-identical old profile objects, 33 rejected metadata
controls, 24 normal arithmetic-terminal calls and 6 detected compiled wrong
implementations. All 20 preserved release locks remain unchanged.

The complete archive contains 1,554 regular files and preserves 49,609,506
uncompressed bytes. Its SHA-256 is
`cd531ee93f08d63703c5417ab6d397d4aafce33f828334931773b9a5853771f8`.
Every archive member was streamed back and compared against
`complete-members.json` before this receipt was written. The archive includes
both output trees and both command logs; repeated inputs and native compiler
bytes are retained, not inferred from the summary.

The real timer terminal was compiled and its complete linked text inspected.
The privileged image was never executed on the host. Actual privileged calls
and guest executions are both zero. This batch does not qualify a timer
coordinator in the default kernel, and full Linux acceptance remains **HOLD**.

The focused workflow also parsed successfully. Its final complete release
validator and receipt assertions were executed against the local release
output. Remote execution remains a separate check.
