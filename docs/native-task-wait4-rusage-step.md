# Ordinary wait4 consumption with bound child-resource collection

`native_task_wait4_rusage_step(raw:readbuf, live:mutbuf, work:mutbuf) -> u64`
combines the existing raw wait4 planner, complete four-export terminal owner,
and complete resource-values object. It produces a kernel-owned wait result and
child rusage snapshot while adding that child's terminal total to the parent's
reaped-child aggregate exactly once. It uses the unchanged ordinary Disjoint
profile, complete original objects and independent original numeric/wait oracles.
No default Makefile, boot path or syscall route is changed.

## Owned state and event binding

The three complete, pairwise disjoint roots have exact lengths **64, 336 and
1,224 bytes**. The caller retains exclusive serialized ownership of both mutable
roots and a stable raw request throughout the call. These are ordinary allocated
buffers. Pointer validity, task authority, scheduler ownership and cross-root
hardware atomicity are not established by numeric fields in this packet.

| live interval | Contents |
| --- | --- |
| `[0,128)` | Complete original canonical terminal/wait ledger |
| `[128,216)` | Original raw88 parent reaped-child aggregate |
| `[216,248)` | Four u64 words: version 1, child PID, child incarnation, event epoch |
| `[248,336)` | Original raw88 child terminal total |

The child total must already be a coherent terminal contribution including any
resources that the externally authenticated owner attributes to its reaped
descendants. The parent aggregate must belong to the same parent as the ledger.
This component checks the child PID, incarnation and normal-event epoch against
the complete canonical ledger, using full u64 comparisons. It cannot authenticate
the producer of those facts. Actual CPU sampling and the lifetime/coherence of
the accounting source remain owner obligations.

The provider contracts are unchanged:
[raw wait planner](../compatibility/task-wait4-plan-abi.json),
[terminal owner](../compatibility/task-terminal-wait-abi.json), and
[resource values](../compatibility/task-rusage-values-abi.json). The new
[ABI](../compatibility/task-wait4-rusage-step-abi.json) pins each complete original
source and ABI by bytes, Git blob and SHA-256 on main source baseline
`89147c2904c56644aafd303c855ea77c1d29c18f`.

## Validation and commit order

All three shapes are checked before payload access. The unchanged raw planner
retains its low-32-bit PID/options normalization, original refusal priority,
complete parent/epoch admission and canonical ledger checks. Its real full-u64
return must be zero before a complete live336 copy is staged privately.

For a normal child result, the caller checks the accounting binding, calls the
original resource merge on parent88 and child88, and calls the original snapshot
on child88. Every borrow ends before the real full-u64 return is tested. Only
successful calls stage the merged parent total. For other dispositions the
accounting records are preserved without validation and the private snapshot is
zeroed. Thus invalid unused accounting bytes cannot change ECHILD, WNOHANG or
BLOCK_PENDING behavior.

The original consumer then revalidates the complete original plan against the
private ledger. Only its real zero return permits publication. Public payload
and rusage are written, the complete staged live336 is copied back, and public
READY is written last. There is no later normal-refusal branch. Every normal
nonzero return preserves all **336 live bytes** and all **272 public work bytes**;
private scratch may change. Old READY values do not authorize a new result after
a refused call. This is ordinary normal-return preservation, not fault rollback
or a concurrent-reader publication protocol.

The underlying consumer advances the epoch and consumes one normal event.
Reusing the old request returns the original stale-epoch refusal. A refreshed
request observes the retained CONSUMED record and produces ECHILD without a
second resource merge. Child PID reuse with another incarnation or another
terminal event cannot match the retained resource binding.

Resource arithmetic remains exactly the original provider contract: wrapping
u64 sums for the additive fields, maximum for peak RSS, equal page-shift units,
and the original signed-timeval normalization. No saturation rule is added.
Returned rusage is the child's terminal total before its merge into the parent.

## Work and result layout

| work interval | Contents |
| --- | --- |
| `[0,272)` | Public result: header128 plus rusage144 |
| `[272,608)` | Complete staged live336 |
| `[608,960)` | Original raw-planner workspace352; plan288 begins at 672 |
| `[960,992)` | Original consumer reply32 |
| `[992,1080)` | Staged merged parent raw88 |
| `[1080,1224)` | Staged child rusage144 |

The 16 header words are READY `HIAW4R01`, version 1, result bytes 272,
disposition, return-result-present, planned Linux result, wait-status-present,
normal wait status, child PID or zero, consumed-event flag, registry epoch after,
event epoch or zero, rusage-present, child incarnation or zero,
parent-total-updated, and reserved zero. Rusage occupies bytes 128 through 271.
Non-child success publishes rusage-present zero and zero snapshot bytes.
BLOCK_PENDING still has no completed wait return; ECHILD remains a planned
Linux result inside a successful component packet.

## Complete qualification campaign

The separate CLI/Make stages are explicit and have no inter-target prerequisites:

```sh
make -f tools/task_wait4_rusage_step.mk check-task-wait4-rusage-step-source
make -f tools/task_wait4_rusage_step.mk prepare-task-wait4-rusage-step
make -f tools/task_wait4_rusage_step.mk build-task-wait4-rusage-step-native
make -f tools/task_wait4_rusage_step.mk verify-task-wait4-rusage-step-native
make -f tools/task_wait4_rusage_step.mk test-task-wait4-rusage-step
make -f tools/task_wait4_rusage_step.mk verify-task-wait4-rusage-step-saved
```

The builder freshly compiles every complete object twice with empty PATH, checks
all metadata and text, admits exactly four objects/14 records/five relocations,
and binds all nine exports. Only the five declared rel32 slots may change during
linking. Every complete export graph must satisfy the unchanged standalone rule
`3 * (bound + 8) + 4096 <= 65536`. The original prelink24 capacity and locks are
preserved. No bootstrap or provider-source replacement is implicit.

The deterministic full campaign contains **1,958 external caller entries**:
1,926 production observations and 32 explicitly controlled observations. It
retains every original ordinary raw-wait vector as an input vector, adds full
64-bit event-binding mutations, all original resource format refusals, time and
counter boundaries, 64 mixed-counter records, and retained-root histories.
Histories prove one successful live consumption/merge, stale-request refusal,
refreshed ECHILD, and recovery using the same live/work roots after refusal.

Four controlled complete-provider graphs normally return `0x100000000` after
their real operation: planner, consumer, merge and snapshot. A fifth graph
changes only the caller's private staged epoch to zero before the unchanged
consumer, demonstrating that original consumer refusal leaves live/public
unchanged. These are allocated-buffer functional controls, not trap or fault
tests. Each controlled graph retains all complete objects and the same ABI,
link/metadata/stack checks; it is identified separately from production.

Every call retains complete before/after guarded roots, actual disjoint ranges,
full-u64 return, source checks and complete loaded-text checks. All allocations
survive to final reread. ATTEMPT, RETURN, RAW and VERIFIED journal stages are
persisted separately; raw bytes precede comparison assertions. Acceptance needs
all 1,958 observations and all 7,832 journal stages. Failure prefixes and all
compile outputs are retained. Saved verification rereads the full original
reports and observations and executes zero new subjects. No case count, source
closure, compiler lock or stack limit is reduced after failure.

The import closure is first rebuilt from the complete original provider walkers
and all transitive local imports. Subsequent checks reuse that parsed graph only
after rereading every constituent source byte and checking every local module
and package candidate, including candidates that did not previously exist.
Any byte, candidate-presence or symlink change refuses reuse. Every entry still
rereads all current and saved source files, checks their complete hashes, and
freshly parses both critical coordinator and builder ASTs before and after the
call. The cache stores exact source bytes; file timestamps do not authorize it.

The new source and test entry are a candidate until their complete fresh native
and host reports pass. The original accounting 674-entry evidence retains its
original source attribution and is not execution credit for this caller.
Real scheduler samples, current-task authentication, physical resource teardown,
default `wait4` routing, user-memory copyout and guest behavior remain separate.
Full Linux acceptance remains **HOLD**.
