# Ordinary-buffer CPU interval accounting v1

This component implements a numerical state machine for supplied timestamps and
mode changes. It has no hardware clock read, scheduling hook, trusted current
task source, syscall entry, or production runtime integration. Its inputs cannot
authenticate a task or establish that an elapsed interval actually ran on a CPU.

The HIA source uses the already locked disjoint ordinary-view compiler. One
complete ELF object exports init, update, and snapshot, with no external
imports or relocations. The author tool emits source and a byte-exact ABI
manifest. The source manifest records its source-candidate provenance; actual
native execution belongs in a separate native campaign report.

## Byte contract

All fields are little-endian unsigned 64-bit words. All lengths are exact and
checked before payload access. Each mutable root must be disjoint from every
other live root. The caller provides valid backing allocations and serializes
all access. Bytewise publication is not atomic.

| Entry | Roots, in order | Result |
| --- | --- | --- |
| native_task_cpu_intervals_init_v1 | config64 read-only, state128 mutable | u64 component status |
| native_task_cpu_intervals_update_v1 | request64 read-only, state128 mutable | u64 component status |
| native_task_cpu_intervals_snapshot_v1 | request40 read-only, state128 read-only, output64 mutable | u64 component status |

The state contains these sixteen words:

| Word | Field | Constraint |
| --- | --- | --- |
| 0 | magic | ASCII bytes HIACPU01 |
| 1 | version | 1 |
| 2 | tid | 1 through 2147483647 |
| 3 | incarnation | nonzero u64 |
| 4 | revision | nonzero u64 |
| 5 | phase | 0 through 5 |
| 6 | last_ns | at least epoch_ns |
| 7 | user_ns | u64 bucket |
| 8 | system_ns | u64 bucket |
| 9 | irq_ns | u64 bucket |
| 10 | off_cpu_ns | u64 bucket |
| 11 | epoch_ns | initial supplied timestamp |
| 12 | clock_incarnation | nonzero u64 handle |
| 13–15 | reserved | zero |

The complete state invariant is:

    user_ns + system_ns + irq_ns + off_cpu_ns = last_ns - epoch_ns

The sum is checked without unsigned wrap. An owner with a modular sum that
only appears correct is rejected before any request fields can authorize an
update. No relation between revision and elapsed nanoseconds is required:
zero-time samples and transitions are meaningful and advance the revision.

The config64 fields are
[version, tid, tgid, incarnation, clock_incarnation, now_ns, 0, 0].
Initialization requires every state byte to be zero, tid = tgid in the stated
range, and nonzero incarnation handles. It starts in KERNEL, revision 1, with
last_ns = epoch_ns = now_ns and all buckets zero. Magic is written last.

The update request64 fields are
[version, tid, incarnation, expected_revision, clock_incarnation, now_ns,
target_phase, 0]. All fields are compared at their full width. The target phase
is the operation: it is not an event code to be truncated or remapped.

The snapshot request40 fields are
[version, tid, incarnation, expected_revision, clock_incarnation].
Output64 contains
[user_ns, system_ns, irq_ns, off_cpu_ns, epoch_ns, last_ns, phase, revision].
Snapshots of EXITED records remain valid and return the stored totals; they do
not extrapolate time.

## Modes and interval attribution

| Phase | Meaning | Bucket charged until the next boundary |
| --- | --- | --- |
| 0 | KERNEL | system_ns |
| 1 | USER | user_ns |
| 2 | IRQ_FROM_KERNEL | irq_ns |
| 3 | IRQ_FROM_USER | irq_ns |
| 4 | OFF_CPU | off_cpu_ns |
| 5 | EXITED | no further updates |

Allowed changing edges are KERNEL to/from USER, KERNEL to/from IRQ_FROM_KERNEL,
USER to/from IRQ_FROM_USER, KERNEL to/from OFF_CPU, and KERNEL to EXITED.
Every non-EXITED phase also accepts a sample to the same phase. EXITED rejects
all updates, including a same-phase update.

An accepted boundary computes delta = now_ns - last_ns and adds it only to
the bucket associated with the *previous* phase. It then sets last_ns,
target_phase, and revision + 1. There is no nested IRQ or scheduling inside IRQ
in this bounded interface, and it is not a complete scheduler model.

For a valid owner, conservation and now_ns >= last_ns imply that the new total
is now_ns - epoch_ns, which is at most the u64 maximum. Therefore a selected
bucket overflow is not reachable from a valid owner with a lawful timestamp.
The implementation still checks it defensively. Tests use malformed-owner
rejection for impossible sums rather than claiming a reachable overflow case.

## Refusal and ordering

Component statuses are positive values, not Linux errno encodings.

| Value | Name |
| --- | --- |
| 0 | OK |
| 1 | BAD_SHAPE |
| 2 | BAD_CONFIG |
| 3 | STATE_NOT_EMPTY |
| 4 | BAD_STATE |
| 5 | BAD_REQUEST |
| 6 | OWNER_MISMATCH |
| 7 | CLOCK_MISMATCH |
| 8 | STALE_REVISION |
| 9 | EXITED |
| 10 | CLOCK_BACKWARDS |
| 11 | REVISION_OVERFLOW |
| 12 | BAD_TRANSITION |
| 13 | COUNTER_OVERFLOW |

Initialization checks lengths, whole zero state, then config. Updates check
lengths, whole state, request version/reserved, owner tuple, clock, revision,
EXITED, monotonic time, revision capacity, transition, and bucket capacity.
Snapshots use the shared state/request/owner/clock/revision checks.

Every refusal preserves all mutable bytes. Every read-only root is preserved
on both success and refusal. A rejected snapshot leaves the complete previous
output unchanged. No status is silently narrowed to 32 bits.

## Native qualification and evidence

The independent Python oracle uses unbounded integer arithmetic and its own
transition table. It imports neither the HIA author nor the compiler.
Fixtures include every transition pair, zero intervals, dirty initialization
at every byte, shape boundaries, malformed owner fields, request priority,
large simultaneous bucket partitions, full-width handles, backward clocks,
revision exhaustion, EXITED snapshots, and full u64 timestamp boundaries.

Four histories retain each actual state allocation across calls. The ordinary
history starts at 100 ns and ends at 330 ns with user/system/IRQ/off-CPU totals
80/40/30/80 and revision 16. Other histories reach the largest u64 timestamp,
exercise zero-time transitions there, and reach the last revision. The runner
does not inject a new owner between history updates.

The native build executes two byte-identical empty-PATH compiler invocations,
the locked admission gate, a full-object link, whole loaded-text comparisons,
and a complete export call-graph stack analysis using the unchanged stack
policy. The stand-alone 64 KiB policy budget is not an assertion about the host
Python stack or the production kernel's stack.

Each native call saves full before/after buffer envelopes with 64-byte canaries.
Its actual observation is flushed to the journal before mathematical acceptance.
The saved reader rechecks source closure, compiler and tool identities, object,
ABI records, admission results, linked text, stack graph, immutable journal,
every observed byte, and retained addresses. It does not load a target library.
Saved-data consistency checks alter copies of records and require rejection.

This campaign uses valid ordinary backing memory. It makes no protected-page,
invalid-pointer, memory-fault, scheduler, hardware-clock, or guest execution
claim. Runtime integration and real process accounting remain separate work.

Example commands, using the already qualified compiler directory:

    python3 -I -S -B tests/test_task_cpu_intervals_v1.py --core-compiler CORE --disjoint-compiler-dir DISJOINT --output NEW_NATIVE_DIR
    python3 -I -S -B tests/test_task_cpu_intervals_v1.py --verify-only NEW_NATIVE_DIR/report.json
    python3 -I -S -B tests/test_task_cpu_intervals_v1.py --saved-checks NEW_NATIVE_DIR/report.json --output NEW_SAVED_DIR

Native results are recorded separately so this contract and its frozen source
closure do not change after a run.
