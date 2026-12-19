# HIA branch integration audit — 2026-12-18

The current main and the runtime97 integration draft do not contain all existing HIA development. Seven paginated branch reads returned 624 branch rows. That listing is not an atomic snapshot. The two branch comparisons below are bound to exact immutable commit and complete recursive-tree identities.

GitHub's compare response lists at most 300 changed files for these large branches. This audit therefore reads the complete trees and compares each blob's mode and Git object identity against the common ancestor and runtime97 draft tree `b36be63a07992e86c798c809a91d9a395d29caf4`. It neither merges a branch nor grants execution credit.

## Existing implementations to integrate

| Incoming branch group | Exact commit | Changes against its common ancestor | Comparison with runtime97 draft |
| --- | --- | --- | --- |
| Task authority and pool pair | `aefbc213500a22e98a53578fccb6155ffef02c23` | 39 source paths and 270 evidence paths | All 309 changes are one-sided; no conflicting source path |
| Wait observation and wider runtime development | `e6627d5dd3b84d383c7e27587157c85d6e0fe327` | 346 source paths and 2,209 evidence paths | 304 one-sided source paths and 42 conflicting source paths |

The task-pair branch contains `default_task_authority.hepta`, `default_task_pool_pair.hepta` and `task_pair_authority.hepta`, plus their contracts, original host and guest harnesses, stack checks and evidence. These existing implementations should be reviewed and integrated before writing replacements. A conflict-free tree addition alone does not establish that the default kernel invokes them or that their historical qualification transfers to a new image.

The wider wait branch contains wait4 and waitid normal-step, siginfo, rusage and CPU-time components, as well as boot observation/progress, storage preparation, brk coordination, exec vectors/candidate, FIONBIO and additional TLS ownership. Its conflicts overlap the primary boot assembly, runtime builder and support, Make targets, two workflows and historical runtime binding checks. Its storage and boot owners must be compared semantically with the independently developed runtime95–97 owners; selecting one branch by its runtime number would lose obligations.

## Main integration update

Main commits `b2b2aa3c`, `4ffaa776`, `37c13bda`, `f4a148db`, `7acc9e83`
and `1a7bf423` have now integrated task authority/pool, owner/paging, the four
versioned VM graphs, exact request-model identity repairs, complete request
behavior evidence and main CI admission. The original tree comparisons above
remain historical observations of their exact source heads.

Fresh qualification includes 16 task-pair guests, 7,827 authority and 1,636 pool
calls, 2,381 owner and 4,724 paging calls, 4,461 state calls and 4,600 request
calls. These counts retain their separate component/guest scopes; default task
activation, complete wait/process semantics and live mapping publication still
need integrated execution evidence. The remaining overlapping runtime branch
must be reconciled without replacing already qualified ownership decisions.

## Integration order

1. Finish and preserve the frozen runtime97 component, transport and final-image work as its own source-bound result.
2. Read the original task authority/pool evidence and qualifications, add the compatible existing source and evidence, then connect the selected owner to the actual default kernel path with fresh image and stack checks.
3. Reconcile the wait branch's overlapping owners and invocation order. Preserve both branches' original evidence and record which exact implementation owns each current call and state transition.
4. Qualify the resulting single source and image with the required current runtime matrix. Host component counts, old guest runs and source-only checks retain their original scope.

The machine-readable [source comparison](../validation/hia-branch-integration-audit-20261218/source-comparison.json) contains all 385 changed source paths from these two comparisons and their base/current/incoming identities. The [observed branch list](../validation/hia-branch-integration-audit-20261218/branches.json) retains the 624 returned names and heads. This audit covers those two exact branch trees; it is not an implementation audit of all 624 branches or proof of whole-Linux completion.
