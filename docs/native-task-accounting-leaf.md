# Ordinary task accounting event reduction

This component retains one **externally supplied per-task numeric stream** in
an exclusively owned ordinary record. It initializes a fresh record, applies
the exact next event once, optionally seals that stream, and projects the
current numbers into the existing CPU-adjustment and resource-sample layouts.
It does not obtain events from a scheduler, clock, MM or I/O owner.

The HIA source is [task_accounting_leaf.hepta](../src/task_accounting_leaf.hepta).
The exact byte contract is [task-accounting-leaf-abi.json](../compatibility/task-accounting-leaf-abi.json).
The [deterministic author](../tools/author_task_accounting_leaf.py) emits source
text using the unchanged resource-value author helper. The
[independent integer oracle](../tests/task_accounting_leaf_oracle.py) operates
on data bytes without interpreting or running HIA.

## Why this is a separate record

The reviewed owner snapshot is
`9e8704d480e217f8c1d24b369d7eefb0165e02b3`, tree
`b68b34fc02371c2d4379dae80b9850955be12595`. The complete, nontruncated path
listings contain 428 entries under `src`, 577 under `docs` and 204 under
`compatibility`. This is a path inventory plus selected full-source review;
it does not claim that every repository source file was inspected.

The reusable existing contracts have concrete limits:

| Existing source at that snapshot | Useful information | Missing accounting contract |
| --- | --- | --- |
| [x86_task_lifecycle.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/9e8704d480e217f8c1d24b369d7eefb0165e02b3/src/x86_task_lifecycle.hepta), blob `c114a011362f346945d28af9047864da520dcacf` | Two records of TID, TGID, PPID and active; same-group worker activation/retirement | No incarnation, resource counters, accounting event sequence or retained dead-thread totals |
| [x86_syscall_task_view.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/9e8704d480e217f8c1d24b369d7eefb0165e02b3/src/x86_syscall_task_view.hepta), blob `30ea5054925426b56628d949c42526e3d91770f9` | Reads a caller-supplied identity snapshot | Does not authenticate the actual current task or a source of resource samples |
| [task_terminal_wait.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/9e8704d480e217f8c1d24b369d7eefb0165e02b3/src/task_terminal_wait.hepta), blob `34e801b1c9819ac3cfe5e5dd9c0c5ab02d364e0b` | Permanent parent/child identity, normal terminal event, one logical consume | Its 128-byte ledger has no accounting payload; its terminal event does not prove physical task termination or a resource transfer |
| [task_cputime_values.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/9e8704d480e217f8c1d24b369d7eefb0165e02b3/src/task_cputime_values.hepta) | Exact arithmetic over supplied current40 and previous24 | Does not own the task/group lifetime to which previous24 belongs |
| [task_rusage_values.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/9e8704d480e217f8c1d24b369d7eefb0165e02b3/src/task_rusage_values.hepta) and [task_rusage_adjusted_snapshot.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/9e8704d480e217f8c1d24b369d7eefb0165e02b3/src/task_rusage_adjusted_snapshot.hepta) | Sample normalization, numeric merge and complete ordinary output formatting | No live sampling, group membership, task authority or real child resource ownership |
| [task_times_values.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/9e8704d480e217f8c1d24b369d7eefb0165e02b3/src/task_times_values.hepta) | Four supplied adjusted/group and waited-child ns values to x86-64 USER_HZ=100 fields | Does not acquire or aggregate those group/child values |

The [lifecycle audit](native-process-lifecycle-integration-audit.md) is a
retained audit of its own older fixed main commit. Its task-table observations
remain consistent with the exact two source blobs above. Its historical
runtime/object counts are not new execution results for this component.
The reviewed [README](https://github.com/TrillionniumFoundation/HeptaKernel/blob/9e8704d480e217f8c1d24b369d7eefb0165e02b3/README.md)
and [complete acceptance contract](initial-audit.md) continue to distinguish
ordinary components from default process integration and full Linux acceptance.

No directly reusable accounting-event interface was found among these inspected
task/value contracts. This file therefore defines a new ordinary event protocol.
It does not rename an existing numeric helper as a real kernel sampling owner.

## Three exports

Every buffer is live, fully allocated, stable for the whole call and disjoint
from the others. Every mutable buffer has one exclusive owner. The read buffers
remain immutable through the call. There are no allocations, retained pointers,
imports, syscalls or privileged operations.

| Export | Arguments and exact sizes | SysV argument words |
| --- | --- | ---: |
| `native_task_accounting_leaf_init` | read config64, mutable state160 | 4 |
| `native_task_accounting_leaf_apply` | read event136, mutable state160 | 4 |
| `native_task_accounting_leaf_snapshot` | read state160, mutable current40, mutable sample96 | 6 |

All return a complete u64. A zero return means the ordinary record operation
completed. A normal nonzero return preserves **every mutable byte**. No pointer
accessibility checks, protected-page behavior or fault rollback are part of this
contract. Wrong numerical record fields and wrong sizes are data refusals only.

Stores are bytewise. Source-level store order is documented, but this is not
atomic multiword publication, synchronization, durable logging or an exception
transaction. A sequence or version word is not a concurrent reader protocol.

## Initialization and identity

config64 contains eight little-endian u64 words:

| Offset | Field | Admitted value |
| ---: | --- | --- |
| 0 | version | Exactly 1 |
| 8 | TID | 1 through 2,147,483,647 |
| 16 | task incarnation | Any nonzero u64 |
| 24 | TGID | 1 through 2,147,483,647 |
| 32 | group incarnation | Any nonzero u64 |
| 40 | page shift | 10 through 63 |
| 48 | I/O accounting enabled | Exactly 0 or 1 |
| 56 | CPU mode | Exactly 0 for tick-adjustment input or 1 for precise input |

All comparisons use the entire u64. A high-word value with a plausible low word
does not pass a header, PID, mode or page constraint. Task and group incarnation
tags are separate domains; the reducer neither increments nor allocates them.
TID equal to TGID is allowed, and unequal TID/TGID is allowed. The caller must
establish actual group membership and the meaning of each lifetime.

After checking both root sizes and every configuration field, initialization
requires **all 160 state bytes to be zero**. It then writes the supplied identity
and configuration, LIVE, sequence zero and ten zero counters. Version 1 is the
last source store. A nonzero byte anywhere in state refuses initialization;
there is no reset or reuse operation.

This makes accidental in-protocol reset explicit. It cannot prevent an external
caller from erasing memory. The owner must preserve this record's lifetime and
custody; a newly zeroed allocation is a different externally established
lifetime, not proof that an old task was safely reaped or recycled.

## State and events

state160 contains twenty little-endian u64 words:

| Offset | Meaning |
| ---: | --- |
| 0 | Version 1 |
| 8 | Phase: 1 LIVE, 2 SEALED |
| 16, 24 | TID and task incarnation |
| 32, 40 | TGID and group incarnation |
| 48 | Last accepted sequence |
| 56, 64, 72 | Fixed page shift, I/O flag, CPU mode |
| 80, 88, 96 | User CPU ns, system CPU ns, scheduler-runtime-like ns |
| 104 | Maximum supplied RSS high-water observation, in pages |
| 112, 120 | Minor and major fault counts |
| 128, 136 | Per-task read and write byte totals |
| 144, 152 | Voluntary and involuntary context-switch counts |

A canonical state has valid configuration and phase. Sequence zero requires
LIVE and all ten counters zero. I/O disabled requires both byte totals zero.
Other numeric fields retain their full u64 bit patterns. A valid record may
contain wrapped totals; it is not automatically within the narrower active
tick-adjustment domain of the CPU module.

event136 contains version, kind, the four identity words, next sequence and ten
numeric words. Its first seven words occupy offsets 0 through 48. The numeric
payload at 56 through 128 follows the counter order in state160.

- Kind 0 adds a payload and keeps the stream LIVE.
- Kind 1 adds that final payload and changes LIVE to SEALED.
- Nine fields are deltas: user ns, system ns, runtime ns, minor faults, major
  faults, read bytes, write bytes, voluntary switches and involuntary switches.
- RSS is an absolute high-water observation. The new value is the unsigned
  maximum of the old and supplied values.

Every numeric sum keeps the low 64 bits. This arithmetic policy does **not**
apply to the event sequence. The first accepted sequence is 1; each subsequent
event must supply exactly the previous sequence plus one. Duplicate events,
skipped sequences and stale task/group tags refuse without writing. The
transition from UINT64_MAX-1 to UINT64_MAX is allowed, but the sequence never
wraps to zero. A LIVE record at the maximum can still be read; it cannot accept
another event, including a later seal. A producer needing a final seal must
reserve its final available sequence.

Apply validates exact shapes, event version/kind and the full state representation
before checking LIVE. It then checks all four identity words, sequence headroom
and the exact successor. Every check and all ten new counter calculations finish
before the first store. Success writes the ten counters, phase and finally the
new sequence. No checked arithmetic or rejecting branch follows the first store.

SEALED describes this protocol's stream only. It is not EXITED, a waitable zombie,
an authenticated dead-thread transfer or a child-reap event. Apply cannot update
or unseal it; snapshot remains available.

## Exact numeric correspondence

The fixed Linux reference is
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

[kernel/sched/cputime.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/cputime.c)
updates task user and system counters in nanoseconds and obtains group CPU and
scheduler runtime from separate live/dead accounting. The event fields carry
supplied deltas in those units. This reducer does not decide user/guest/IRQ/steal
classification, read the clock, choose CONFIG_VIRT_CPU_ACCOUNTING behavior, or
implement the real sampling/locking path. CPU mode is explicit input metadata
for the existing numeric adjustment API, not proof of the running kernel's
configuration.

[include/linux/task_io_accounting_ops.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/task_io_accounting_ops.h)
accumulates per-task read/write **bytes** and obtains inblock/oublock by shifting
the per-task total right by nine. Disabled CONFIG_TASK_IO_ACCOUNTING supplies
zero for those block queries. Accordingly:

1. Add event byte deltas to the same task's byte totals modulo 2^64.
2. Snapshot that task's complete byte totals.
3. Normalize that sample through `native_task_rusage_normalize_sample`, which
   performs the per-task division by 512.
4. Only then aggregate separate task raw88 records.

Two 256-byte events for **one task** produce 512 bytes and one block. Two
different tasks with 256 bytes each contribute zero plus zero blocks. Dividing
each event before accumulating, or summing different tasks' byte totals before
dividing, changes the answer. The reducer performs no byte-to-block conversion.

[kernel/exit.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c)
retains dead-thread counters and per-task block projections under the signal
statistics lock. Waited-child transfer uses group-adjusted CPU totals and
separate child counters, with RSS combined by maximum.
[kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
adds per-thread counts, treats maxrss separately, and consults the MM high-water
source. These are obligations for future producers/aggregators. The numeric
max in this record does not authenticate an MM observation or establish the
correct Linux group RSS value.

## Snapshot and existing numeric components

Snapshot accepts either LIVE or SEALED. It validates all three lengths and the
whole canonical state, reads the required values, then writes all 40 current
bytes and all 96 sample bytes. It never writes state.

current40 is exactly:
`(1, cpu_mode, utime_ns, stime_ns, runtime_ns)`.

sample96 is exactly:
`(1, page_shift, io_enabled, utime_ns, stime_ns, maxrss_pages,
minflt, majflt, read_bytes, write_bytes, nvcsw, nivcsw)`.

There is no rounding, tick projection, time normalization or CPU adjustment here.
Submicrosecond nanoseconds and high u64 bits remain intact. The layouts match
[CPU current40](../compatibility/task-cputime-values-abi.json) and
[resource sample96](../compatibility/task-rusage-values-abi.json).
The [adjusted resource composition](native-task-rusage-adjusted-snapshot.md)
can subsequently use both projections, under its own unchanged contract.

A later caller must bind previous24 to the same task/group lifetime and retain
that association when passing projected bytes. This record contains no previous
adjustment state. Snapshot outputs deliberately contain only the existing numeric
layouts; they omit the identity tags. Reusing a previous state from another
lifetime or mixing projections from different records remains a caller error.

The reducer can accumulate values whose active tick adjustment would reject,
such as an overflowing user-plus-system sum. That later normal numeric refusal
must not be relabeled as a failure to apply an already accepted event. No
automatic compensation or rollback spans these components.

The [times module](native-task-times-values.md) requires adjusted **group**
and waited-child totals. This leaf snapshot alone supplies neither of those
aggregates and does not complete times(100).

## Normal return values

| Signed interpretation | Condition | Changed roots |
| ---: | --- | --- |
| 0 | Completed init, apply or snapshot | Only the operation's documented full output/state fields |
| -22 | Wrong shape, configuration, canonical state, event version or kind | None |
| -11 | Apply identity mismatch or wrong next sequence | None |
| -114 | Init found a nonzero state; apply found valid SEALED state | None |
| -75 | Apply found matching LIVE state with exhausted sequence | None |

The ABI records their complete u64 representations and exact precedence.
These are component record statuses; no Linux syscall error behavior is claimed.

## Validation and remaining boundary

The author only emits/checks text. Source review, static type/CFG checks and
integer-oracle results are retained separately with exact source identities.
A custom source checker is not a HIA compiler. Source-only results do not imply
object reproducibility, machine-code correctness, ABI acceptance, stack bounds,
native calls, guest execution or syscall qualification. Those remain pending
until independently performed and retained.

The minimum following integration work remains concrete: acquire and classify
events from actual task owners; establish identity/incarnation custody and event
ordering; bind MM observations; retain dead-thread group totals exactly once;
maintain independent waited-child aggregates and previous-adjustment ownership;
then connect a coherent selection to existing formatters. Kernel locking,
interrupt/SMP ordering, runtime wait/reap authority, scheduler block/wake,
usercopy, default routing and the complete Linux acceptance gates remain open.
No existing task/wait ABI, shared production file or stopped area is changed.
