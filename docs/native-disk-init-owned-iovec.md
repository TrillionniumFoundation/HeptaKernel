# Owned-page readv/writev in the disk-init runtime

The HIA frame owner handles x86-64 `readv` (19) and `writev` (20) through the
existing ownership planner, physical transfer terminal, and native scalar file
owners. Both the iovec array and its buffers may use the retained legacy page,
initialized process pages, or admitted anonymous pages. Legacy arrays can
describe owned buffers, and owned arrays can describe mixed legacy/owned data.

The resident-file limits remain: two files of at most 4,096 bytes each, eight
descriptor and OFD slots, one live process on one BSP, and stable mappings
throughout a call. Full Linux filesystem, process, scheduler, SMP, arbitrary
fault recovery, and full-kernel acceptance remain HOLD.

## Operation order

The syscall number, descriptor, and vector count use their specified low 32
bits. Original full-width registers and the existing private request remain
unchanged. A separate scalar request holds the normalized read/write number,
staging address, bounded count, and copied prefix.

The unchanged scalar admission path first runs with count zero, preserving FD,
mode, canonical graph, and execution-pin checks before table access. Zero
vectors never read the array. Counts above 1,024 return EINVAL; no smaller
artificial vector limit is introduced.

For nonempty arrays, the entire numerical table range is checked first. The
caller captures chunks of at most 4,096 bytes into a private 16,384-byte table,
checking every completely captured row's signed length before a later chunk.
An earlier negative length therefore wins over a later table mapping fault.
An incomplete base or length word produces EFAULT. Only initialized captured
bytes are inspected. A separate range pass follows complete import and checks
every data range, including zero-length ranges. Single-vector lengths are
clamped to `MAX_RW_COUNT` before this check; multi-vector original ranges are
checked before capping the aggregate length.

The complete logical length is checked against the original shared OFD cursor,
including append requests. Zero total returns before that check or payload
access. Since the scalar preflight accepts at most 4,096 bytes, this logical
check is separate from the bounded resident-file transfer admission.

All descriptors are imported before payload effects. A `readv` destination may
overwrite the user array without changing later vectors. Read data is staged
before scatter; write data is gathered into a separate flat payload. One scalar
commit publishes the completed prefix, updating the shared cursor and relevant
generations once. A later data fault preserves a positive result. A first-byte
fault returns EFAULT. The retained write commit also preserves its sparse-fault
effect: an admitted zero-prefix write beyond EOF may zero the gap and extend
size to the existing cursor before EFAULT, without advancing that cursor.

## Context and provider binding

The outer context grows to 106,496 bytes. Its original 81,920-byte VM layout
and 65,600-byte ownership prefix remain fixed. Legacy delegation borrows only
the original 81,920-byte prefix.

| Region | Offset | Bytes |
| --- | ---: | ---: |
| Retained context prefix | 0 | 81,920 |
| Immutable imported vector table | 81,920 | 16,384 |
| Flat payload | 98,304 | 4,096 |
| Independent scalar request | 102,400 | 136 |
| Copy request | 102,536 | 64 |
| Copy plan | 102,600 | 192 |
| Control words | 102,792 | 32 |

Private HIA functions are added inside the existing usercopy-frame object.
The runtime still contains 77 unique native objects; the other 76 remain byte
identical to the reviewed owned-open build. The released compiler profile and
all scalar, ownership, and transfer providers remain unchanged.

The builder binds the exact outer size and assembly argument, retained VM
prefix, six new regions, vector syscall list, and complete vector contract.
The mandatory synchronous boot-stack proof remains required. It is not a
general syscall or nested-interrupt stack proof.

## Qualification

The host campaign executes the real HIA caller with six native scalar provider
objects; only ownership planning and physical copying use bounded memory
doubles. Its 325 cases include 285 comparisons against the original independent
single-page iovec model and complete unaligned 1,024-vector arrays. It compares
raw return frames, all modeled virtual pages, the complete canonical file
graph, original request bytes, and all context bytes outside writable regions.
Loaded native text is checked before and after execution. Source, interpreter,
compiler, linker, provider, command, and report identities are retained and
reread before PASS.

The independent semantic model imports length words before base words and
retains an immutable tuple. It does not consume native plans or reuse the HIA
chunking algorithm. The scratch-byte model is separately checked against that
semantic model for every guest vector call's return, file state, and user pages.

Four ordinary disk programs run on both PC and Q35: **8 boots, 224 completed
syscalls, and 96 vector calls**. They cover noncontiguous backing, cross-page and
read-only tables, mixed legacy/owned data, partial results, table/output alias,
unaligned 1,024-item tables across five pages, error order, cursor limits,
append, and sparse writes. The observed transfer totals are 279,842 imported
table bytes and 9,248 payload bytes; reports separate legacy copies from owned
physical-terminal transfers.

QMP observes and stops the guest without mutating live memory or registers.
Complete initial and anonymous pages, file state, allocator/page-table
publication, syscall return records, original context, and all 24,576 new
scratch bytes are compared. Per-call kernel state is not captured; the report
distinguishes user return records and final memory from that stronger claim.

The targets `test-disk-init-owned-iovec-caller` and
`test-disk-init-owned-iovec-runtime` run in the native ext2/VFS workflow and
retain their artifacts. `--smoke` runs one development workload and leaves suite
qualification false. Published evidence also includes the retained sequential,
positional, fstat, stat, pathname-input, and open/openat guest regressions on the
same frozen image.
