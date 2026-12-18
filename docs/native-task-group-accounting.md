# Ordinary group accounting numeric snapshot

This component reduces one **externally supplied coherent collection of task leaf records**. It produces the existing current40 CPU-adjustment input and raw88 resource input in one ordinary output root. It does not discover a thread group, sample a task, acquire a lock or establish resource ownership.

The source is [task_group_accounting.hepta](../src/task_group_accounting.hepta), the exact record contract is [task-group-accounting-abi.json](../compatibility/task-group-accounting-abi.json), and the text-only [author](../tools/author_task_group_accounting.py) uses the unchanged resource author helper. The [independent integer oracle](../tests/task_group_accounting_oracle.py) consumes byte strings and performs no HIA or native execution.

## Ordinary roots and descriptor

The single export is:

`native_task_group_accounting_snapshot(read descriptor64, read leaves160N, mut public128) -> u64`

The three arguments use six external SysV argument words. Every root must be live and fully allocated for its complete declared length. The read roots must remain immutable for the entire call. All three roots are disjoint, and public128 has one exclusive owner. There are no allocations, retained pointers, imported components, syscalls, privilege changes or concurrent-reader protocol.

Descriptor64 has eight little-endian u64 words:

| Offset | Meaning | Admitted value |
|---:|---|---|
| 0 | Version | Exactly 1 |
| 8 | TGID | 1 through 2,147,483,647 |
| 16 | Group incarnation | Any nonzero complete u64 |
| 24 | Page shift | 10 through 63 |
| 32 | I/O accounting enabled | Exactly 0 or 1 |
| 40 | CPU mode | Exactly 0 or 1, as in current40 |
| 48 | Leaf count N | 0 through floor(UINT64_MAX / 160) |
| 56 | Reserved | Exactly 0 |

The count limit is checked before multiplying by 160. The leaves root must then contain **exactly 160*N bytes**, with no trailing data. It is a bound required by address-width arithmetic, not a claim about the maximum size of a real Linux thread group. The descriptor and public root lengths are exactly 64 and 128.

Every comparison uses the entire u64. Plausible low words with nonzero high bits do not pass a version, TGID, page, flag, mode or reserved-field check.

For a valid descriptor, the empty collection is accepted. It produces zero numeric totals and valid current/raw metadata. The leaf root has length zero and no leaf byte is read. A future native fixture must still supply ordinary owned backing; no inaccessible-pointer or alias experiment is part of this contract. Accepting the numeric identity element does not establish that a real Linux group is empty.

## Canonical leaves and duplicate identities

Each 160-byte row is the unchanged [task accounting leaf](../compatibility/task-accounting-leaf-abi.json) representation:

| Offsets | Fields |
|---|---|
| 0, 8 | Version 1, phase 1 LIVE or 2 SEALED |
| 16, 24 | TID and task incarnation |
| 32, 40 | TGID and group incarnation |
| 48 | Last accepted event sequence |
| 56, 64, 72 | Page shift, I/O flag, CPU mode |
| 80, 88, 96 | User ns, system ns, scheduler-runtime-like ns |
| 104 | Maximum supplied RSS observation in pages |
| 112, 120 | Minor and major faults |
| 128, 136 | Complete per-task read/write byte totals |
| 144, 152 | Voluntary and involuntary context switches |

TID must be in 1..2147483647 and task incarnation must be nonzero. All five group/configuration words must exactly match the validated descriptor. Thus each row also has the canonical TGID, group incarnation, page, I/O and CPU domains.

Both LIVE and SEALED are readable. Sequence zero is canonical only for LIVE with all ten counters zero. A nonzero sequence, including UINT64_MAX, is readable in either phase. Disabled I/O requires both byte totals to be zero. No leaf is changed or unsealed.

The complete pair **(TID, task incarnation)** must be unique across the entire supplied collection, including nonadjacent rows and rows in different phases. Same TID with a different incarnation, or same incarnation with a different TID, forms a different numeric identity and is accepted. Whether both records belong in a real snapshot remains the producer's membership/lifetime obligation.

Per-leaf sequence values need not equal one another. They belong to separate event streams. The caller must supply a coherent, stable collection; this function cannot create cross-task coherence by comparing unrelated sequence numbers.

The duplicate check compares each row with every earlier row. It uses O(N²) comparisons and O(1) auxiliary runtime storage. The call graph is nonrecursive. No hidden mutable scratch root or task-count cap is introduced. A real caller must separately budget the work required for its collection.

## Numeric reduction and units

The fixed primary Linux source is commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

[kernel/sched/cputime.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/cputime.c) obtains group user/system time and scheduler runtime from retained signal values and live threads under its actual read-side synchronization. This component performs only the supplied numeric additions. User ns, system ns and runtime ns retain nanosecond precision. There is no time rounding, tick projection, CPU ratio adjustment or sampling here.

[kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c) adds per-thread fault, context-switch and block counts, and treats maximum RSS separately. This component adds those supplied counts and takes the unsigned maximum of supplied leaf RSS pages. A maximum over these supplied values is not proof of the real group's MM high-water measurement.

All nine additions keep the low 64 bits: user/system/runtime ns, minor/major faults, inblock/oublock, and voluntary/involuntary switches. RSS uses unsigned maximum. This is the explicit numeric policy of the existing leaf/raw-merge contracts and Linux's unsigned accounting additions. Wrapped totals are not automatically within the active tick-adjustment domain of the CPU module. A later normal refusal by that module does not invalidate this completed numeric snapshot.

[include/linux/task_io_accounting_ops.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/task_io_accounting_ops.h) obtains block counts by shifting each task's accumulated byte total right by nine. Therefore this reducer performs:

1. Read the complete accumulated byte total of one leaf.
2. Shift that leaf's value right by 9.
3. Add those already converted block counts across leaves.

Two 256-byte events already accumulated in **one task** give 512 bytes and one block. Two separate tasks with 256 bytes each give zero plus zero blocks. Dividing event deltas early or adding different tasks' bytes before dividing changes the result.

[kernel/exit.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c) transfers dead-thread values and per-task block projections into signal state under the actual statistics lock. Including a SEALED leaf here does not implement that transfer, authenticate task exit or ensure that a leaf is counted exactly once across an external retained summary.

## Exact public128 layout

The output root combines two existing layouts:

| Public range | Existing layout | Complete words |
|---|---|---|
| [0,40) | current40 | version1, CPU mode, user ns, system ns, runtime ns |
| [40,128) | raw88 | version1, page shift, user ns, system ns, max RSS pages, minflt, majflt, inblock, oublock, nvcsw, nivcsw |

The two occurrences of user/system ns use the same computed aggregate values. Identity/incarnation tags and leaf sequences are deliberately absent from these existing numeric layouts.

A later owner may pass current40 to [task_cputime_values](../compatibility/task-cputime-values-abi.json) with a previous24 bound to the **same group lifetime**. To form adjusted rusage, a future composition must replace raw88's user/system values with the resulting adjusted pair before passing it to the existing raw88 snapshot formatter. That composition is not part of this export.

**raw88 already contains block counts.** It is not sample96 and must not be sent through `native_task_rusage_normalize_sample` again. The existing adjusted-snapshot composition that accepts sample96 cannot consume this raw88 directly. There is no implicit conversion or second I/O division.

## Validation and publication order

The source checks descriptor/public sizes, validates every descriptor word and count arithmetic, then validates the exact leaf-array length. It walks every leaf, checking its full canonical state, metadata agreement and complete identity uniqueness before adding its values.

All checks, input reads and numeric calculations finish before the first output store. Registers/stack SSA values carry the ten accumulators. On success, the source writes 14 numeric/configuration words, raw version at public offset 40, then current version at offset 0. Every public byte is written.

The only normal failure status is the full-u64 encoding of-22, `18446744073709551594`. Every normal nonzero return preserves all prior public128 bytes; the two inputs remain untouched on both success and failure. This is a component data status, not a promise about Linux syscall errno behavior.

The documented store order is not atomic publication, multiword synchronization, exception rollback or durable storage. The exclusive stable-root precondition remains essential. Pointer accessibility and fault behavior are outside this contract.

## Concrete language boundary

The main loop carries 14 logical block parameters: descriptor, leaves, public, index and ten accumulators. The retained fixed HIA backend at Hepta commit `565ee9bb13c06e6aaf748611747617379b76c4c2` has a 16-argument edge limit and stages each typed parameter slot before copying into destination slots. Logical edge parameters are distinct from external machine-call argument words.

The export uses six SysV words. Internal leaf-match and duplicate-prefix calls use five; the unchanged renamed read/write byte helpers use three/four. No function call relies on additional stack-passed arguments. No compiler or policy change is made.

Index safety is a source invariant:0<=index<N,160*N<=UINT64_MAX, and the last byte read is at most160*N-1. The prefix scan stays strictly below the validated current index. Both loop increments are below the natural count bound. This proof is about lengths and integer arithmetic under complete ordinary backing; it is not a pointer validation mechanism.

A custom static checker binds exact predicates, CFG edges, source field expressions, units, output store order and helper bytes. It is not the HIA compiler. Source-only model/static results do not establish compiler acceptance, object reproducibility, ABI gates, measured stack use, native observations, guest execution or full Linux acceptance.

## Remaining integration obligations

This export only reduces the supplied collection. Actual group membership, task/group incarnation custody, event classification, scheduler and MM sampling, coherent acquisition, live/dead membership transitions, exactly-once dead-thread retention, waited-child/reap ownership and previous-adjustment ownership remain external obligations.

No frozen145,156 or188 source, root Makefile, compiler policy, usercopy, protected-pointer path, fault path, default syscall router or acceptance gate is changed. Full Linux acceptance remains HOLD.
