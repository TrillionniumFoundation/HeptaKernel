# Current100 ordinary-graph assertions in two dedicated workflows

This evidence covers a CI-only correction after source commit
`4490005b400431e9360cf58e2dfd5c987ec856ef`. The activation and paging workflows
still compared the current runtime's ordinary graphs with the historical
92/93-object predecessor plus `[2,1,1]`. That suffix stopped at runtime97 and
omitted the callback dispatcher, boot progress and boot observer graphs.

`review.json` records all eight source files with exact SHA256, the `build`
expression and independent `verify_build` assertion for each layer. The
historical activation and paging bootcall additions preserve the ordinary
graphs; the next six layers append `[2]`, `[1]`, `[1]`, `[2]`, `[1]`, `[1]`.
The complete current100 suffix is therefore `[2,1,1,2,1,1]` from either the
92-object stop-start predecessor or the 93-object activation predecessor.

`fix.patch` changes only the two current aggregate expressions. Historical
receipt authentication, predecessor counts 92 and 93, all object-prefix
checks, all original test counts, commands and timeouts remain unchanged.
The two workflows passed 21 `bash -n` checks and three embedded-Python parse
checks after the change. All eight native builders and verifiers retained
their recorded source hashes.

The prior broad static reviews established syntax and their specifically
checked invariants; they did not prove every workflow aggregate. This
discovery narrows that earlier interpretation and preserves the omitted
check explicitly. It does not add a native or guest execution result.

The original focused35 and matrix82 workflow files are unchanged. Their
already running clean worktrees remain pinned to commit4490005, with their
own source identities and outputs. This CI-only correction does not restart,
relabel or modify those runs. The dedicated activation and paging workflows
remain separate gates from those two campaigns.
