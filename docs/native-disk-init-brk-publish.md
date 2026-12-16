# Inactive exact heap publication candidate

This separately bound HIA component does not install a syscall 12 route.
Its native entry is privileged and must never be called by ordinary host
campaigns. A successful standalone build proves fresh compilation, complete
native text binding and a static standalone stack bound for its exact bytes.

## Reconstruction and source accounting

The earlier publisher disappeared with an executor filesystem. Its recorded
source SHA-256 was
74e337c1f382f88d974fdb3284bcfc651735b82e38212262f277c07bd93ebf35.
Its earlier 58,122-byte native text and 41,536-byte standalone requirement
do not qualify this reconstruction. The old receipt is never reused.

The existing kernel-tlb profile emits the source entry f0. The builder
renames only that public ELF symbol to native_disk_init_anon_publish.
A request extent of 1,536 bytes selects the new mode; every other extent
calls the original legacy entry.

All fourteen original HIA functions are retained. Only the old entry
definition changes from f0 to bp_legacy. Their exact hashes are in the ABI.
The composite native object would replace the prior publisher object.
Retained source bodies must not be reported as a byte-identical predecessor
native object.

Ten read-only admission functions come from the exact heap shadow at
SHA-256 ff45ba534cb4385eca45aac3519596fe1af2c29c29cefe4fd9b9d907cf974115.
The explicit scalar adaptation converts readbuf/usize representations to
u64 addresses, replaces three constant read-range loans with base-plus-offset
addresses, removes loan-end annotations and adds the existing privilege
effect to readers. A separate hsb_read_word wrapper uses retained av_load64.
Complete before/after function hashes bind that transformation. It does not
inherit physical publication qualification from ordinary shadow tests.

The author contains literal HIA and deterministically appends the retained
functions. It emits no native machine code.

## Request and shared state

The borrowed signature remains readbuf, mutbuf, readbuf, or six machine
words. New mode requires extents 1536/4096/4096. Reusing the terminal name
does not qualify its expanded semantic footprint.

The request is context+2048, with magic HKBKP001 and version 1. Operation 2
grows and operation 3 shrinks. Its header words are magic, version, operation,
root, PDPT, kernel PD, user PD, current anonymous table, candidate table,
kernel first, kernel last, heap first, heap capacity, physical first, physical
last and owner context.

| Region | Request offset | Bytes | Exact source |
| --- | ---: | ---: | --- |
| Header | 0 | 128 | Admitted geometry |
| HIABRK01 state | 128 | 64 | context+752 |
| Original brk plan | 192 | 128 | context+816 |
| Old heap book | 320 | 544 | context+8736 |
| Staged heap book | 864 | 544 | context+16928 |
| Six claim frames | 1408 | 48 | context+53440 |
| Reserved zero tail | 1456 | 80 | All zero |

Every snapshot byte is compared. The state, plan and books form the same
contiguous 1,280-byte input as the qualified ordinary shadow. The plan
decision must equal the operation.

The owner envelope remains 65,600 bytes and anonymous context 40,960 bytes.
HKVMC002/HKVMR002 version 2 carries two independent 64-slot ownership books.
The physical pool and its actual capacity remain unchanged. The global
mapping epoch is anonymous_generation + (heap_generation - 1), checked with
anonymous_generation <= UINT64_MAX - (heap_generation - 1). The readable
maximum pairs do not overflow an intermediate sum. This mode changes
mappings and refuses global or heap-generation exhaustion before mutation.

Heap generation must not exceed the byte-state epoch. Generation one
requires the initial break and empty heap. Anonymous parity stays
(anonymous_generation - 1) & 1. Heap-only transitions must preserve every
legacy anonymous history field.

## Admission and effect order

The new path requires IF clear, retained paging mode, bounded resident
geometry, exact current CR3 and retained parent relationships. All 512
kernel identity leaves must retain their original 2 MiB geometry. It checks
v2 state, generations, live/free counts, snapshots and the complete logical
shadow admission. The active anonymous table is checked both by the retained
validator and against its unchanged book.

The current user table stays root+20480. All 512 entries are checked.
Code entry 0, stack entry 2 and data entries 4 through 7 must match the six
original claim frames. Heap entries 8 through 71 match the old heap book
with NX|USER|WRITE|PRESENT; other entries are zero. Hardware A/D bits are
allowed only on existing nonzero leaves.

The candidate is private heap-only scratch in the inactive anonymous table.
Its heap entries must exactly match the new book and all other entries are
zero; no A/D bits are accepted. It must never be installed as PDE0 because it
intentionally omits the six original mappings.

After complete admission, only the changed PT0 heap span is written.
Installation writes the upper NX word before the lower PRESENT word.
Removal clears the lower PRESENT word before writing the upper word.
The same CR3 is reloaded after all stores. No ordinary refusal branch remains
after the first store.

| Return | Meaning | Ordinary memory effect |
| ---: | --- | --- |
| 0 | Exact span published; same CR3 reloaded | Changed PT0 span |
| 6 | Invalid geometry or header | No writes |
| 9 | Stale CR3, parents or identity mappings | No writes |
| 10 | Invalid context, snapshots, plan or tables | No writes |
| 16 | IF enabled | No writes |

This is not an atomic multi-entry operation. Exclusive nonreentrant BSP
custody with no interrupt, NMI, other processor or external writer is
required. Recovery from a hardware fault after mutation is unqualified.
The publisher does not write official PMM metadata, either book, logical
brk state, anonymous history, candidate scratch or the request.

## Remaining activation obligations

The caller must authenticate the immutable pool and initial claim, both
books and exact official/staged PMM metadata with combined ownership.
Copied records and numeric geometry do not prove physical ownership.
Every grown frame must come from the real PMM and be cleared by the actual
retained zero owner before publication.

The coordinator must keep official state unchanged on every prepublication
failure, preserve anonymous history on heap-only changes, and finish the
logical brk transition only after actual publication succeeds. It advances
heap and global mapping generations once. Byte-only break changes advance
only the byte-state epoch.

All PMM consumers and mmap/mprotect/munmap paths must share that owner set.
Usercopy producers and consumers must bind the global epoch, and the consumer
must recheck actual PT0. These obligations remain unfinished. Callback91
is not enabled.

The complete caller graph needs a fresh stack proof covering combined
ownership, allocator, shadow, publisher and caller debt. The standalone
publisher bound does not prove that graph.

## Fresh standalone compilation

Use an isolated checkout and fresh output directory:

    python3 -B tools/author_disk_init_brk_publish.py --check
    python3 -B tests/disk_init_brk_publish_build_support.py \
      --kernel-compiler-dir /path/to/qualified/kernel-compiler \
      --output /path/to/fresh/publisher-result

The helper validates the existing compiler lock, compiles twice with empty
PATH, requires equal ELF outputs and no undefined symbols, then renames only
the public symbol. It links sealed immutable snapshots for read-only ELF
and stack analysis. It never loads the shared object or calls a native
subject entry.

Source, compiler, tool and artifact bytes are reread after inspection.
The unchanged margin is three times the function bound including one CALL
return address, plus 4,096 bytes, within the fixed 65,536-byte standalone
budget. Failure retains a FAIL receipt. A COMPILED receipt still records zero
subject calls, privileged executions and guest boots. Runtime qualification
and full Linux acceptance remain HOLD.
