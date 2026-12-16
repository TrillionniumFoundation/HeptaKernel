# Initial-task owner guard: bounded source-model evidence

The frozen guard source has an observed campaign of **277 source-model calls
and 277 normal returns**. An independent read-only review checked the driver,
its three scalar roles and every saved allocation and attempt record. This
package preserves that original run; assembling it did not repeat the model
campaign or execute a compiler, native entry, provider, library or guest.

The interpreted source is `src/disk_init_task_owner_guard.hepta`, blob
`f2f90698ce13311347c4d02f1e67b9ffc486f8bf`. The exact driver is
`2328d3f3b6e5ad332a41afb334d46dd9fc23a8b2`; the existing HIA source-model
core remains `17640f77dd5ccaeb1a67042ca2006145cf1b286d`. The guard source is
closed: three functions, nineteen blocks, nineteen local call sites and no
imports or stores. Its two private helpers are byte-identical to those in
the frozen initial-owner source.

## What was checked

The guard receives a readonly 128-byte owner view and three u64 values. After root
shape and full owner-format admission, it compares the incoming frame with
stack top minus 160, observation-point RSP with stack top minus 224, and the
linked callback entry with owner field 96. The original owner geometry
ensures that both subtractions cannot wrap on the admitted path. A bad owner
is refused before those scalar comparisons.

The fixtures cover all 64 bits of each scalar, zero and maximum-u64 boundaries,
minimum and maximum admitted stack tops, refusal precedence, retired or
invalid records, and several incorrect role substitutions. These include
RSP measured inside the guard CALL at top minus 232, the initial context frame
substituted for the current frame, and a synthetic high-alias return-RIP value
substituted for the callback entry. That last value is synthetic; it is not
an observed runtime instruction pointer.

| Returned status | Meaning | Observed returns |
| ---: | --- | ---: |
| 0 | All conditional numerical relations agree | 7 |
| 1 | Wrong owner-root size | 5 |
| 2 | Invalid owner record or geometry | 33 |
| 3 | Incoming-frame mismatch | 78 |
| 4 | Observation-point RSP mismatch | 78 |
| 5 | Callback-entry mismatch | 76 |
| **Total** | | **277** |

Every allocation is saved in full before and after the source-model call,
including both 32-byte guards. The original run compared 53,057 allocation
bytes: 35,329 payload bytes and 17,728 guard bytes. No source-model byte store
was recorded. Shape refusals read no payload bytes; record refusals read 128;
admitted records read 144, including the two final field rereads. The largest
case used 2,651 interpreter steps and call depth 3.

The guard uses the already reviewed `owner_format_valid` Python oracle from
driver `34823f9219835ba0cc8bf95a41c6cb18bf34412d`. That driver's campaign and
main do not run here. The original owner component receives zero HIA calls
in this guard campaign; its earlier 3,377-attempt campaign (3,374 source entries and three pre-entry contract refusals) was not repeated.
The oracle's numerical checks and the source interpreter are separate paths.

## Complete retained evidence

The [original report](../validation/task-owner-guard-source-model-8180/report.json)
is preserved as blob `844bc8c362a50ba6ca908bd2db3237cccb0e662c`.
The complete [case transcript](../validation/task-owner-guard-source-model-8180/cases.jsonl)
is 936,898 bytes, blob `1f6db65b4c33d5432b4dad6355984e40da3ae86e`.
The complete [attempt ledger](../validation/task-owner-guard-source-model-8180/attempts.jsonl)
is 223,795 bytes, blob `e61c1923d8690501a1c43eb6118a43d3f5606086`.
All unsigned 64-bit values remain in their original text, without a JavaScript
number parse or report reserialization.

The package includes the original stdout, ten fixed source-input snapshots,
four auxiliary-input snapshots, and the
[independent review](../validation/task-owner-guard-source-model-8180/independent-review.json)
`151e7c713ad11c76d287fde7c41b6fdb4fffe82b`. The independent review read all 18
original input and artifact identities, checked every saved before/after
allocation and guard, and found that the complete attempt-ledger bytes equal
the projection of the corresponding case rows. It did not import or execute
the driver, oracle or HIA model. The source-model records are evidence of the
original run, not additional executions attributed to the reviewer.

The previous pending-review manifest
`5e0051870abf02c436645dce0649cbf486974934` is retained
[unchanged](../validation/task-owner-guard-source-model-8180/prior-pending-manifest.json).
The new [delivery manifest](../validation/task-owner-guard-source-model-8180/manifest.json)
adds the completed review and repository tree paths. Historical absolute
paths inside the original reports remain untouched. Full original bytes,
rather than rewritten summaries, are the retained evidence.

## Qualification boundary

One deliberately coordinated synthetic owner record and matching scalar
tuple passes. That case makes the boundary explicit: numerical agreement
cannot authenticate owner storage, select the real current task, establish an
MM lifetime or prove the origin of the incoming frame, RSP and callback.

This campaign does not qualify machine code, the original views compiler on
this source, a linked runtime caller, an architectural return, privileged
effects, process synchronization or default runtime activation. The owner
must still come from the actual admitted producer and the callsite must bind
the unique resident owner root and real machine arguments. Those obligations
are separate. Full Linux acceptance remains **HOLD**.
