# Serialized task accounting publication and snapshot

The ordinary HIA owner in `src/task_accounting_owner.hepta` associates a coherent
resource-accounting snapshot with one positive PID, a nonzero task incarnation
and a nonwrapping publication revision. It maintains the three consecutive raw
records consumed by the existing `native_task_getrusage_values_step` provider.
The process is explicitly a single-thread leader, so SELF and THREAD are exact
copies of the same supplied own-process record. CHILDREN is a separate supplied
cumulative record and never inherits the current process's RSS peak.

This component establishes byte-level ownership and freshness under exclusive
caller serialization. PID/incarnation equality checks the supplied handle; it
does not acquire an authenticated current task from the scheduler. CPU samples,
thread-group aggregation, child-reap accounting and the lifetime of the owner
remain responsibilities of the integrating kernel. The default kernel and
syscall routing are unchanged.

## Native interfaces

All fields are little-endian u64 words. Each root is a fully allocated ordinary
buffer. Mutable roots must be disjoint from every other root for the complete
call; read-only roots must remain stable. The released disjoint compiler lowers
each buffer to pointer and length, with at most six machine argument words.

| Export | Roots | Result |
| --- | --- | --- |
| `native_task_accounting_init` | read config32, mutable owner328 | Initialize a completely zero allocation; revision becomes 1. |
| `native_task_accounting_publish` | read request208, mutable owner328 | Validate the whole old owner and request, replace the supplied own/children records, then increase revision once. |
| `native_task_accounting_snapshot` | read request32, read owner328, mutable output264 | Validate before copying all three raw88 records in SELF, CHILDREN, THREAD order. |

The config words are version1, PID in 1..INT_MAX, nonzero incarnation, and page
shift in 10..63. That page range is inherited from the numeric rusage provider;
it does not claim all those values describe supported x86 configurations.

The owner has this layout:

| Offset | Size | Meaning |
| ---: | ---: | --- |
| 0 | 8 | `HIAACO01` magic |
| 8 | 8 | version1 |
| 16 | 8 | PID |
| 24 | 8 | incarnation |
| 32 | 8 | nonzero publication revision |
| 40 | 8 | immutable page shift |
| 48 | 16 | reserved zero |
| 64 | 88 | SELF raw record |
| 152 | 88 | CHILDREN raw record |
| 240 | 88 | THREAD raw record, exactly equal to SELF |

Each raw record retains version1, the same page shift and nine numeric words:
user/system nanoseconds, peak RSS in pages, minor/major faults, 512-byte input and
output blocks, voluntary and involuntary context switches. Numeric counters
accept every u64 bit pattern; this publication layer does not rescale, clamp,
sum or otherwise reinterpret the supplied aggregates. The existing rusage
provider remains responsible for the native signed timeval and RSS projection.

The first 32 request bytes are version1, PID, incarnation and expected revision.
Publication appends own raw88 at offset32 and children raw88 at offset120. A
snapshot request has only the 32-byte prefix. Every public entry checks exact
full-width lengths before any payload access.

## Update and refusal behavior

Initialization checks the config and every owner byte before writing. It writes
the owner magic last. Publication checks request version, complete canonical old
owner, all three handle words, revision headroom, and both incoming record
headers before its first store. It copies own to SELF, children to CHILDREN, own
to THREAD and writes revision+1 last. Reusing a successfully consumed publication
request is stale. No revision wraps and there is no in-place reset or PID reuse
entry point. Reinitialization requires a fresh, fully zero allocation whose
lifetime and quiescence the caller must establish.

Every normal refusal preserves the entire mutable root. Snapshot errors preserve
all output bytes, including any previous valid snapshot. State corruption in
either raw header, reserved header words or the SELF/THREAD equality check is
rejected before output. A valid owner at revision UINT64_MAX can still be read;
further publication returns the headroom error.

| Full-u64 status shown signed | Meaning |
| ---: | --- |
| 0 | Completed |
| -22 | Wrong exact shape, config/request version, or incoming record header |
| -5 | Existing owner is noncanonical |
| -11 | PID, incarnation or expected revision differs |
| -75 | Publication revision would wrap |
| -114 | Initialization allocation contains a nonzero byte |

These are private component statuses, separate from the Linux result returned by
the existing getrusage selector. Publication is not atomic for concurrent readers:
revision-last ordering does not replace a lock or a memory-ordering protocol.
All callers and readers must hold the same exclusive serialization across the
whole operation. The supplied aggregates may not be trusted as live accounting
merely because the owner accepted them.

## Reproduction

```sh
python3 -I -S -B tools/author_task_accounting_owner.py \
  --check src/task_accounting_owner.hepta
python3 -I -S -B tests/test_task_accounting_owner.py \
  --core-compiler /absolute/path/to/core/native-compiler \
  --disjoint-compiler-dir /absolute/path/to/disjoint \
  --output /owned/new/accounting-owner
python3 -I -S -B tests/test_task_accounting_owner.py \
  --verify-saved /owned/new/accounting-owner/report.json
```

The runner compiles the owner plus the complete unchanged getrusage and rusage
providers twice with empty PATH, runs the existing capacity24 native prelink
gate, binds all linked and loaded text, and analyzes every exported machine-code
stack graph under the unchanged 65,536-byte and `3 * (stack + 8) + 4096` policy.
Native buffer observations are compared with a separate Python model, including
identity/full-width freshness, byte guards, successive publications, revision
limits and all three getrusage projections. The saved verifier rechecks every
record with that independent model and makes zero native subject calls.

Actual native counts and measured stack bounds belong to the produced report.
No guest execution, current-task sampling, privileged user copy, SMP behavior,
default syscall activation or full Linux acceptance is established here.

The existing numeric semantics and pinned Linux sources remain documented in
[resource values](native-task-rusage-values.md) and
[getrusage selection](native-task-getrusage-values-step.md).
