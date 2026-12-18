# Source-only CI run 50275290082: retained original evidence

The GitHub push run for owner commit 3a9af4d5ed982ade97bd76bcbaecd7f2c4b42c91
(tree cdbb4b4867323a98c01538ba9f88a7fba7495528), attempt 1, completed successfully.
The original API run, job, and artifact responses and the exact downloaded artifact
ZIP are retained here. Job 155067536966 executed the source-controller step from
2026-12-18T11:21:53Z to 2026-12-18T11:22:08Z; its upload completed successfully.

## Observed source acceptance

| Component | Actual source files | Required tools | verify_inputs wall seconds |
| --- | ---: | ---: | --- |
| Composition | 202 | 58 | 0.211622334 / 0.212299290 / 0.211283632 |
| Wait4 original baseline | 189 | 56 | 0.953295099 / 0.938304583 / 0.943798427 |

Each component completed one prepare call and three complete current/saved input
verification calls. Complete source bytes and both critical Python AST identities
were checked. The original prepared reports remained byte-identical. Both component
paths had a recorded peak process RSS of 64,618,496 bytes. Timing observations belong
to this CI environment and do not qualify a local execution budget.

The 1,826 composition and 888 wait4 case inventories, plus 994 and 1,680 comparator
rejections, are source/model observations. Recorded HIA compiler, C compiler, and
project native component entry counts are all zero. Runtime and host qualification
remain false; full Linux acceptance remains HOLD. The five wait4 source-order
lexical fixtures are retained and were independently reconstructed by the passive
artifact audit; they are not native execution probes.

## Independent passive artifact audit

The original 4,008,183-byte ZIP has SHA-256
4e3e594b75874b5205d92317f6e0330614cef9a2287170ea38d4f0c14a679722.
All 658 retained files (15,830,599 uncompressed bytes) were hashed. The audit binds
214 complete source snapshots, all declared current/saved source inputs, controller
and workflow Git objects, every pinned source, the complete 8,548-leaf Git tree,
source preservation before/after, original Git metadata, all six timing records,
the artifact inventory, and the terminal receipt. A supplementary exact-membership
check also confirms there are no additional or missing files in the retained
source-snapshot and component prepared-input subtrees.

artifact-audit-revision3.json is the full audit. The auditor source, exact invocation,
stdout, stderr, exit record, and original tool return are retained. The local auditor
performed no project imports, controller calls, HIA/C compilation, or native component
calls. The original ZIP contains the controller's raw stdout/stderr and source records.

## Scope and separation

This package belongs only to run 50275290082. Runs 50281576052, 50279379035, and
50282283960 are independent and their outcomes are not substituted here. Local source
run 138 is also separate. The previous local formatter UNKNOWN result remains
unresolved by this CI observation. Private signed-download material is excluded from
this public evidence package.

This is a prepared validation-only publication package. Creation of this package
does not create a Git commit, update a ref, start CI, or rerun any job.
