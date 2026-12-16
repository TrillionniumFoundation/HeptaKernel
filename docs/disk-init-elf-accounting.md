# Whole-image ELF accounting for the bounded disk-init profile

This independent HIA source derives Linux-style ELF accounting values from the
same complete, immutable ELF byte view that it checks. It does not accept
caller-supplied start/end numbers as evidence of ELF admission. It is not wired
into shared VM, a syscall route, an exec commit, or RLIMIT_DATA enforcement.

The implementation is authored source plus a static derivation. No native
compilation, native entry, library load, prelink entry, privileged operation or
guest is credited to this component. Full Linux acceptance remains HOLD.

## Interface

```text
native_disk_init_elf_accounting(image:readbuf, record:mutbuf) -> u32
```

The released profile is `hepta.hia.program.link-views.v1`. The two views consume
four machine argument words. The profile already supports the retained complete
ELF admission body and ordinary byte publication used by the earlier metadata
component; the new source requires no new opcode, allocation, foreign call,
compiler capacity or toolchain lock. Source-level expressibility is distinct
from a successful compilation of this new object.

The complete image must have 176 through 65,536 allocated bytes. Record must
have exactly 48 allocated bytes. The caller keeps both roots resident, stable
and pairwise disjoint throughout the synchronous call, and keeps the image
immutable. Shape checks do not prove actual pointer provenance or residence.
There is no scratch root and no input accounting record.

All output words are little-endian u64:

| Offset | Field | Meaning |
| --- | --- | --- |
| 0 | magic | ASCII `HIELFAC1` |
| 8 | version | 1 |
| 16 | start_data | Maximum admitted PT_LOAD p_vaddr, with zero load bias |
| 24 | end_data | Maximum admitted p_vaddr + p_filesz |
| 32 | start_brk | PAGE_ALIGN(maximum admitted p_vaddr + p_memsz) |
| 40 | elf_memory_end | Maximum admitted p_vaddr + p_memsz, before alignment |

This record contains no current break. A later process owner may initialize
current break from start_brk, but must retain start_brk independently of later
byte changes. No live HIABRK01 state is modified here.

## Admission is bound to the same complete image

The source first checks both shapes, then invokes the existing complete
`src/elf64_load_segments.hepta` algorithm. The only admission adaptation is
renaming its first function and deleting the unused reply/scratch parameters
from that function and its entry block. The frozen source references those
two names only in those declarations and never stores to a buffer. All its
remaining body bytes and the read16/read32/read64 helpers are retained exactly.

The fixed e_phoff=64, e_phentsize=56 and e_phnum=2 checks match the original
`layout_metadata` constraints. Since this component takes no separate metadata
root, the former equality checks against e_entry/phoff/phentsize/phnum supplied
in that root have no independent input left to bind. Conceptually the metadata
would be read from this same image; no metadata is trusted or published first.

The original `layout_policy` and `layout_read` functions are copied verbatim.
Thus ET_EXEC, code/data program-header order, flags, file offsets, virtual
addresses, code-header coverage, code p_memsz=4096 and data p_memsz=16384 remain
unchanged. Combined with the complete admission, this retains file bounds,
filesz <= memsz, entry checks, W^X, overlap refusals and the existing accepted
image restrictions. It is the same bounded profile, not a general Linux ELF
loader. No existing source file is changed.

Only after every admission check succeeds are all six p_vaddr/p_filesz/p_memsz
words read. All four accounting values are computed before the first output
store. The existing bounded metadata_store64 writer is retained with only its
private function definition renamed. Six eight-byte stores publish all 48 bytes.

| Status | Meaning |
| --- | --- |
| 0 | Complete record published |
| 1 through 13 | Original complete ELF admission refusal, unchanged |
| 32 | Image or record shape refusal |
| 64 | Fixed program-header geometry refusal |
| 65 | Fixed layout policy refusal |

Every refusal returns before any record write. These are private u32 protocol
statuses, not Linux syscall errno values. The source has no fallible external
provider after admission; normal memory accessibility and exclusive custody
are caller preconditions. Concurrent visibility and recovery from inaccessible
memory are not established.

## File end and memory end stay distinct

The pinned Linux source is commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
In [load_elf_binary](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/binfmt_elf.c#L1215-L1251),
start_data uses the maximum PT_LOAD start, end_data uses the file-backed end,
and elf_brk uses the memory end. Within this fixed ET_EXEC, zero-bias,
nonrandomized profile, initial start_brk is ELF_PAGEALIGN(elf_brk).

For this existing two-segment, zero-bias, nonrandomized profile:

- Code vaddr is 0x40000000, with 176 <= filesz <= memsz = 4096.
- Data vaddr is 0x40004000, with 0 <= filesz <= memsz = 16384.
- start_data is 0x40004000.
- end_data is 0x40004000 + the admitted data p_filesz.
- elf_memory_end is 0x40008000 and start_brk is 0x40008000.

The source reads both file sizes and both memory sizes; it does not substitute
a constant memory end for end_data. If the data segment has BSS, end_data is
strictly below elf_memory_end. The original 32-byte accepted-range record used
by `native_disk_init_brk_init` contains memory ends, so it cannot on its own
supply end_data. This new record fills that data-flow gap without changing the
initializer or claiming that the process owns a mapped heap.

The fixed profile excludes ET_DYN placement, interpreters, relocation, ASLR,
CONFIG_COMPAT_BRK variants, multiple process images and exec replacement. It
does not decide which checked image is the current process image; that binding
remains with the accepting process/exec owner.

## Reproduction and static derivation

`tools/author_disk_init_elf_accounting.py` verifies nine exact existing inputs,
retains and records original/adapted function hashes, generates the HIA source,
ABI, this document and the static derivation, and rereads the complete inputs.
It supports two text-only modes:

```sh
python3 -I -S -B tools/author_disk_init_elf_accounting.py --check
python3 -I -S -B tools/author_disk_init_elf_accounting.py --output-root /absolute/fresh-directory
```

The output mode requires a fresh directory. Neither mode compiles, links,
loads or executes the HIA subject, runs a native gate or creates an ELF fixture.
The static derivation records the exact retained source, fixed-layout arithmetic
bounds, store intervals, graph inventory and named scope limits. It is a
source derivation, not a machine-checked theorem or an observed native campaign.

## Remaining integration boundary

No shared-VM context field, existing brk plan, shadow, receipt, physical owner,
page table, syscall route, resource-limit owner or main runtime is changed.
The current raw RLIMIT_DATA value and the pre-PAGE_ALIGN check/old-break return
adaptor remain separate work. Actual compilation, complete object/text binding,
stack accounting, and any eventual runtime integration need their own evidence.
