# Canonical frame getcwd: fresh native host checkpoint

Status: **PASS within the fixed resident-root host scope**. Whole Linux
acceptance remains **HOLD**. This checkpoint retains a fresh post-reset run;
it does not reconstruct or count an earlier lost execution.

## Executed results

| Observation | Actual result |
| --- | --- |
| Native frame compilations | 2, byte-identical ELF objects |
| Fresh prelink gate | 1 compilation and 1 native gate call, accepted |
| Linked graph | 32 objects: 1 fresh frame and 31 retained dependencies |
| Graph ABI metadata | 70 records, 47 relocations, 15 seals |
| Native frame entries and completed returns | 761 / 761 |
| Successful fixed-root publications | 241 |
| ERANGE / EFAULT results | 112 / 62 |
| Outer frame refusals | 346 |
| Complete-root bytes compared | 13,637,712 |
| Canary bytes compared | 146,112 |
| Retained before/after trace events | 1,522 |
| Guest boots / privileged calls / owned-candidate execution | 0 / 0 / 0 |

The source pair is unchanged from the applied canonical frame. The nine selected
source inputs were compared with the current checkout. The retained closure has
248 frozen source files. This is not a fresh build of all dependency objects:
the donor's old frame is excluded and its historical execution receives no
credit. The precise graph and compiler identities are in the original reports.

## Exact identities

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Canonical frame source | 165,429 | `25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6` |
| Canonical frame ABI | 24,962 | `6b9fda080743fe7d7410efcdcb519bdd368d5ba80388cc69ba7f6547641edef5` |
| Fresh frame object | 120,232 | `aea4f2eee60a0702d8cbaa8edee00e0e6be9cb277c62718ecda91f79fda1267d` |
| Complete compressed trace | 24,327,452 | `2e7a1685134123f42db688258062e37c8913ee42f57e58f2f17c2fb88449aef3` |
| Full evidence archive | 28,758,975 | `1628a70260c560ebb3a6b3350b9e3ee7fc1cd85b101c0088fd7aff6cccc58994` |

The original archive is
`heptakernel-canonical25-native-requalification-1baf-r1.tar.gz`, retained in the
task's Library. Its 393 members include every trace event, the fresh object,
gate, shared library, all graph objects, compiler artifacts, frozen source
closure, execution scripts and process receipts. Every member was reread and
checked before publication. The archive receipt records the exact byte scope;
the compact reports committed here do not substitute for that raw archive.

## Committed receipts

- `native-execution-summary.json`: original compact native receipt.
- `compile-report.json`: exact compiler qualification and both executions.
- `native-report.json`: complete graph, root and native-entry observations.
- `readback-report.json`: saved-byte and same-oracle trace verification.
- `archive-receipt.json`: complete archive and report identities.
- `post-owned-offline.json`: fresh 620-test callback-workflow rerun after
  `6bcee5711e26e2ce4e8ed0b3cb00267debdad76a`.
- `post-owned-offline-logs.json`: all 28 original command logs, without loss.
- `checkpoint.json`: source, report and scope bindings for this checkpoint.

The rerun passes 25 suites and three author checks. The separate owned-candidate
workflow's 23 tests are not included in that 620 count or in the 761 native
calls. Source interpretation and Linux reference observations remain in their
own checkpoints and are not recounted here.

## Remaining acceptance

The native campaign samples 30 output offsets for immutable cwd `/`; it does
not execute all 4,095 valid offsets or the complete frame harness. The
successful saved-trace replay uses the same oracle and adds no native calls
or independent semantic proof. Two failed reader setup attempts are retained
in the archive, followed by the corrected PASS; neither ran the frame again.

Owned-page provider composition and execution, default-image integration,
guest mappings and fault recovery, mutable or process-specific cwd, mounts
and deleted/unreachable directories remain open. No whole-Linux ledger item
is promoted by this checkpoint.
