# Full User-view and NONBLOCK transport v1

This additive HIA entry places the original NONBLOCK begin/end protocol around
the complete retained User-view syscall bridge. A separate fixed image calls
that entry with the original six machine words and preserves the original
callback observer, dispatcher, completion provider and exit publisher.

The component preserves all 101 original native objects and appends two whole
objects. It uses the genuine initialized singleton context and the original
`0x600000` copy alias. It does not select a new default profile, initialize a
task pair, invoke a TLS provider, or replace the paired completion coordinator.
Full Linux acceptance remains `HOLD`.

## Actual call and result ownership

`native_disk_init_usercopy_nonblock_v1` takes three exclusive mutable roots:

| Root | Bytes | Machine arguments |
| --- | ---: | --- |
| Actual captured syscall frame | 160 | Pointer and length in RDI/RSI |
| Original user copy window | 4,096 | Virtual pointer `0x600000` and length in RDX/RCX |
| Original complete system context | 122,880 | Fixed context pointer and length in R8/R9 |

The new entry returns `u64`. It checks all three exact shapes before reading
payloads, writing the observation or calling a provider. A shape refusal is
full-width `-22`.

After admission, it calls the original `native_disk_init_nonblock_begin` with
the actual frame and complete context. A nonzero begin result is recorded and
returned unchanged. Neither the full bridge nor NONBLOCK end is called.

After begin succeeds, it calls the complete old User-view bridge body with the
same three roots. The bridge's declared result is `u32`. The wrapper records
its actual zero-extended result and passes the actual `u32` to unchanged
`native_disk_init_nonblock_end`. It records and returns the full `u64` produced
by end. It does not replace an exit result with zero.

| Operation | Full bridge result | NONBLOCK end result | Fixed callback behavior |
| --- | ---: | ---: | --- |
| Ordinary completed syscall, including a user-visible Linux error | 0 | 0 | Original dispatcher calls original callback finish once |
| Successful terminal cleanup | 16 | 16 | Original exit publisher runs; callback finish does not run |
| NONBLOCK begin refusal in the declared control | Uncalled | Uncalled | Actual full-width `-5` reaches the original stop path |

The raw frame's RAX contains the Linux syscall result on normal return. It is
distinct from these transport statuses. The normal workload finishes with an
unsupported syscall whose user result is `-ENOSYS`; its bridge/end transport
results are still zero.

### Original source preservation

The source author retains all 28 original User-view function bodies byte for
byte, including the complete old entry body, and adds one wrapper function.
The old entry becomes a local function in the new object. The independent old
User-view object remains present in the linked image too.

All 19 old imports, their contracts and 35 external call sites remain intact.
The two new ordinary imports are NONBLOCK begin and end, one call site each.
The resulting User-view object has 21 imports, one export, 22 metadata records
and 37 external relocations. The original privileged whitelist remains exact:
`native_disk_init_vm_frame` and `native_disk_init_usercopy`. No compiler
whitelist, original provider or profile admission is weakened.

The preserved complete User-view body is necessary because its original
profile does not admit an arbitrary new privileged import of the full bridge
entry. The new source does not contain a shortened bridge or copied expected
result implementation.

## A disjoint observation inside the original context

The wrapper owns the original unused context tail `[122816,122880)`. It writes
eight little-endian words, with no new resident allocation:

| Offset from the context | Field |
| ---: | --- |
| 122816 | ASCII `UCNBTR01` magic |
| 122824 | Version 1 |
| 122832 | Stage |
| 122840 | Full original syscall number from raw offset 112 |
| 122848 | Actual NONBLOCK begin result |
| 122856 | Actual bridge `u32`, zero-extended |
| 122864 | Actual NONBLOCK end `u64` |
| 122872 | Actual final transport `u64` |

Stage 0 initializes the record, with all four result words set to `-115` as
uncalled sentinels. Stage 1 records a begin refusal. Stage 2 follows successful
begin and precedes the full bridge. Stage 3 records the completed bridge/end
sequence. The record is an observation of an exclusively owned invocation; it
is not a physical authority, pointer provenance proof, TLS receipt or paired
capture-serial receipt.

The original User-view scratch ends below 119032. The existing NONBLOCK
sidecar occupies `[119040,119200)`. Neither overlaps the new 64-byte record.
The full original context extent remains 122,880 bytes at the same address.

## Fixed image and complete stack binding

The bootstrap author makes one source substitution: the direct call to
`native_disk_init_usercopy_frame` becomes a direct call to the new wrapper.
Every other assembly statement is retained. The original prologue, actual
capture, callback observation, dispatch, finish/exit routing, frame reload and
ordinary return stay in place.

The native graph contains all 101 original objects plus the complete new
User-view and NONBLOCK objects. The original objects contain 130 external
relocations; the new caller adds 37; NONBLOCK adds none. Every one of the 167
call sites and every native text byte is bound in both ELF64 and ELF32 forms.
All native exports and metadata are also bound. This is a fixed complete image
binding, not a claim that one generic mixed-profile native gate admits the
entire graph.

Two isolated, nonallocated metadata sections retain the new objects' metadata
without changing the original metadata aggregates. The actual linker uses
sealed whole-object descriptors, with singleton descriptor patterns for the
two additional sections. All original writable roots, stack boundaries,
`__writable_start = 0x400000` and `__kernel_end = 0x4d2000` are unchanged.
Readonly requests relocate with the enlarged native text and are rebound.

The unchanged original boot and fault policies and the additive complete
syscall/callback proofs pass. The syscall and callback policies each require
177,856 bytes: three times the 57,920-byte bound plus the original 4,096-byte
reserve. They fit the unchanged 262,144-byte reservations. No privileged
provider or full User-view subject is executed on the host.

The original 101-object report, 553 original source inputs, all original whole
objects, tools and images are reread. Its previously retained full saved
readback remains an explicit prerequisite. This does not claim a newly run
nested historical 101-object verifier; the new image receives its own complete
byte, relocation, physical transport and stack binding.

## Actual guest qualification

The complete release matrix has eight executions of the new image, with six
matched executions of the original 101-object image. Each positive pair uses
the exact same immutable disk, user executable, workload, board and emulator.

| Workload on each board | New image | Matched original image | Calls / completed returns per image |
| --- | ---: | ---: | ---: |
| Normal retained VFS loop | 1 | 1 | 66 / 66 |
| Exit 60 with status 257 | 1 | 1 | 25 / 24 |
| Exit 231 with status -1 | 1 | 1 | 25 / 24 |
| Busy NONBLOCK transaction control | 1 | 0 | 1 observed entry / 0 returns |

Both `pc` and `q35` run every row. This yields 14 actual boots: six positive
new-image boots, six matched original-image boots and two new-image controls.
The positive new image performs 232 syscalls and 228 completed returns. The
matched original images perform the same 232 syscalls. The two control entries
are reported separately.

Positive execution uses the unchanged original QMP runner. It retains the
complete kernel/disk/DMA/allocated-user snapshots, actual CPU and descriptor
state, page tables, debug stream, interrupt trace and command journal. The
original normal-runtime and process-exit observers remain unchanged. They
check complete VFS/canonical state, return registers, user memory, page tables,
descriptor activation, callback counts and terminal behavior. The real exit
workloads first open and duplicate descriptors, read through shared open-file
descriptions, then execute the actual original close-range cleanup. Every FD
and OFD is closed, the actual process32 contains the low-byte exit status, and
the terminal raw frame receives no synthesized return value.

For each positive pair, the new observer compares **all 122,880 context
bytes**, **all 512 runtime bytes** and **all 4,096 copy-window bytes** with the
actual unchanged predecessor execution. The only admitted context difference
is the exact new 64-byte observation. The original image's unused tail must
remain zero, and the new NONBLOCK sidecar must return completely idle.

This matching check includes the old private staging bytes. A rejected fstat
can retain a captured request in those bytes, so treating the whole old scratch
as zero is incorrect. The original failing preflight and its raw snapshot are
retained. The matching predecessor execution directly checks equivalence;
private anonymous staging is not claimed to have a newly authored independent
semantic model.

### The declared begin-refusal control

The control uses the same production image. QEMU starts paused. One hardware
execution breakpoint stops at the fixed bridge call site after all six actual
arguments and original callback observation are present. The runner records
the actual CPU and full frame/context/user/runtime roots. It checks the exact
frame pointer, copy alias, context pointer, lengths, CR3, CPL and stack address.

It then writes exactly one byte: `context[119104] = 1`. The complete context is
read back to verify that single change. The hardware breakpoint is removed
before execution resumes. There are no software breakpoints, register writes,
instruction changes or substituted results.

The actual native begin returns full-width `-5`. The record stops at stage 1;
bridge and end retain their `-115` sentinels. The full context differs from its
pre-call capture only at the declared injected byte and observation. The full
raw frame and copy page are unchanged. The full runtime changes only at the
original failure-status and stopped fields: observed entries remain one and
completed returns remain zero. FD/OFD/process state is unchanged, and the
original stop report and halted CPU are checked.

These controls demonstrate that the added admission guard prevents the full
privileged bridge from running on a busy transaction. They do not count as
successful normal-runtime executions.

## Reproduce and replay

Use `tools/disk_init_usercopy_nonblock_v1.mk` with explicit qualified compiler,
original NONBLOCK, original 101-object report/readback and QEMU paths. The
`disk-init-usercopy-nonblock-v1-all` target orders source checks, native build,
fixed image build, actual guest matrix and strict saved replay even under
`make -j`.

The saved gate requires all eight target cases, all six matched baselines and
the exact 14-boot/232-positive-call/228-return totals. It rechecks source
snapshots, tools, the complete native image and stack proof, user executable
and syscall-plan bytes, exact guest arguments, QMP snapshots, control writes,
all observers and the unchanged disks. Saved replay starts no guest and makes
no subject calls or compiler invocations. Set `TMPDIR` to a writable task-owned
directory; saved independent expectation files must not use a quota-exhausted
system temporary directory.

The release archive retains unsuccessful build/binding/preflight/finalizer
attempts separately. A serialization-only finalizer failure in the first full
matrix does not receive final PASS credit. The corrected frozen matrix is the
release authority. Actual boot totals across attempts must include both full
matrices and the two first-workload preflight boots.

## Frozen release and evidence availability

The authoritative final matrix is the retained ai395 report
`/home/qq/heptakernel-637657-usercopy-nonblock-v1/guest-full-r2/report.json`:
8,213,950 bytes, SHA256
`116c5cddf580ee233e772e21050c666c7b8d0324183ede6a4dbda6277a16cf87`.
Its 800 frozen inputs and 2,265 artifact files pass strict saved replay. The
independent saved review binds both ELF forms, all 103 complete objects and
167 external calls, all 14 boots, six complete predecessor comparisons and
four real exit cleanups. All 80 private saved mutations are rejected. That
review makes no new compiler, guest or native subject executions.

The independent report is 57,873 bytes, SHA256
`5653922703d1843b51ec0b9f8796bdad61d79f1c65042d04330f7928bfe0a728`.
Its complete 23-file raw supplement, including the review script and durable
process logs, is published with this source batch as
`validation/disk-init-usercopy-nonblock-v1-20261222/independent-review-raw.tar.xz`
(37,716 bytes, SHA256
`8cc1be345044db2409d41b3c1745a2ec8e6fa9288da7535be45af51ff8f02956`).

The complete primary raw capsule is already sealed and reread on ai395 at
`/home/qq/heptakernel-637657-usercopy-nonblock-v1/publication-raw-r1/raw-records.tar.xz`.
It contains 22,786 regular files and 1,143,806,342 uncompressed bytes. The
compressed capsule is 56,304,520 bytes, SHA256
`fc6879a9f6a9a3c932bf77902466660e4f915f82885a5490ed629649f80993ec`.
Its GitHub chunk transfer is in progress at this source publication. The
primary capsule is therefore **not yet completely downloadable from this
commit**. A subsequent additive evidence commit will publish and read back
all chunks without changing any frozen source, test or acceptance result.

The retained remote campaign contains five HIA compiler invocations: two
wrapper compilations, two original NONBLOCK compilations and one ordinary
admission-gate compilation. Runtime build attempts additionally use six
assembler-driver invocations. All retained guest attempts total 30 boots;
only the final 14-boot matrix receives the complete release PASS. The matched
positive inputs exercise the real NONBLOCK protocol but do not set
`O_NONBLOCK`; broader flag semantics retain their existing qualification.

## Remaining integration boundary

This version proves the full original singleton bridge and actual NONBLOCK
begin/end execution, including real cleanup. It supplies no actual TLS status.
The TLS frame entry returns delegation status 1 for non-TLS calls; that value
cannot be manufactured from this transport's zero. Running TLS first and then
reusing its modified raw RAX as a syscall number is also invalid.

Paired completion additionally requires genuine initialized per-task contexts,
the correct same-CR3 copy/status aliases, exclusive raw/runtime/authority roots,
the actual selected runtime and the authority capture serial. Its callback
must keep a pending phase-12 syscall until the paired RETURN gate. Reusing this
singleton callback's already completed dispatcher before paired RETURN would
finish the syscall twice. Those physical and TLS-routing contracts remain
outside this component. General scheduling, wait/reap/signals, SMP, nested
entry, faultable arbitrary user pointers and whole-Linux acceptance remain
open.
