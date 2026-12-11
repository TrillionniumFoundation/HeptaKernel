# Disk-loaded ELF programs using the native resident VFS

The disk execution composition loads `/bin/init` from an actual ext2 disk,
obtains its entry metadata through HIA, fills its pages and initial stack with
HIA, and enters that program at CPL3. The program then calls the existing
[native resident VFS bridge](native-ext2-vfs-bridge.md) through real SYSCALL
entry and return. Its instructions are absent from the boot image.

This is boot-time execution of one bounded disk program. It does not implement
the Linux execve syscall, process replacement, Linux exit or default kernel boot.

## Executed ownership chain

| Native owner | Executed responsibility |
|---|---|
| Virtio snapshot coordinator | Read the complete 4 MiB disk and retain device ownership |
| ext2 VFS importer | Initialize two private resident file copies in canonical state |
| ext2 readonly parser | Stat and read actual `/bin/init` bytes |
| ELF metadata owner | Complete admission, then publish entry/phoff/phentsize/phnum |
| ELF page plan and fill | Prepare both file-backed pages and zero BSS |
| ELF initial-stack owner | Build the stack and return the actual initial RSP |
| Native user entry and syscall owners | Enter the loaded program, capture calls and return to CPL3 |
| HIA resident bridge | Construct requests, stage the page and run common VFS operations |

The [new metadata owner](native-elf64-load-metadata.md) preserves the original
20,013-byte admission body. The actual entry frame uses its reply, and the
actual initial RSP uses the native stack receipt. Assembly retains bootstrap,
bounded two-segment placement, AT_PHDR virtual translation, frame-adapter calls,
view arguments and byte observations.

The ordinary graph adds five providers to the previous 27: parser, metadata
admission, page plan, page fill and stack. The unchanged gate32 admits all 32
ordinary objects with 67 ABI records and 40 rel32 calls. Six independently bound
entry/device objects bring the actual graph to 38. This remains a bounded sealed
composition, not general mixed-privilege linker qualification.

## Fixed virtual layout and actual disk dependence

| Virtual region | Purpose |
|---|---|
| `0x40000000` page | RX first PT_LOAD, including the admitted header table and program |
| `0x40001000` page | RW/NX test result storage |
| `0x40002000` page | RW/NX native initial stack |
| `0x40003000` page | Absent stack guard |
| `0x40004000` page | RW/NX second PT_LOAD data and BSS |
| `0x600000` page | Separate resident user window for the VFS bridge |

Initial RSP is `0x40002f80` from the stack receipt. Entry is `0x40000100` or
`0x40000180`, read from the native metadata reply for the independently generated
1/4 KiB filesystem cases. Every virtual mapping has checked physical backing
disjoint from the active DMA, context and 4 MiB snapshot.

All three boot variants are frozen before any of the eight disk programs are
generated. Each program has independently generated code/data nonces and a
token. The four programs that execute read their actual disk data and native
auxiliary vector, compute distinct results and write them back. Independent
review extracts the immediates from disk machine code and reconstructs those
results directly from raw ext2 data. Native text, the full ELF output capacity,
prepared/final user pages, returned frames and all page tables are retained.

The first program segment contains the complete program-header table. HIA
returns phoff/phentsize/phnum; bounded assembly proves table coverage in that
segment and translates the file offset into AT_PHDR. General segment placement
and dynamic linking are outside this contract.

## Formal eight-boot campaign

| Scenario | PC | Q35 | Executed boundary |
|---|---|---|---|
| 1 KiB ext2, valid program | PASS | PASS | 22 syscall and full-return pairs per boot |
| 4 KiB ext2, valid program | PASS | PASS | 22 syscall and full-return pairs per boot |
| Second imported file missing | PASS | PASS | Import refusal before any ELF loader call |
| Invalid ELF magic | PASS | PASS | Native metadata refusal after prior file import |

The four positives complete 88 real SYSCALL entries, 88 native bridge calls and
88 full CPL3 returns. Across all boots, 38 observed loader calls comprise 12
parser calls, six metadata admissions, eight plans, eight fills and four stack
constructions. Four native user entries follow. Exact ext2 executable bytes
compared total 26,112; full executable-envelope comparisons cover 524,608 bytes,
and complete executable-page comparisons cover 294,912 bytes.

The campaign compares 2,707,200 context bytes, including 1,804,800 canonical-state
bytes, and 1,146,880 user/neighbor bytes. Eight snapshots complete 65,536 sector
reads. Whole snapshots and unchanged backing disks each compare 33,554,432 bytes;
complete DMA comparisons cover 294,912 bytes. All 184 sources, 181 native-build
sources and 2915 original artifacts are reread. These are counts for this campaign only.

The two refusal types have different publication boundaries. Missing-second
refusal preserves fresh zero canonical state and never calls the ELF loader.
Bad ELF magic occurs after a successful VFS import: the already initialized
state remains, metadata reply/scratch stay unchanged, and no plan, fill, stack
or user entry occurs. This does not claim rollback of the entire boot sequence.

## Reproduction and remaining work

```sh
make test-native-elf64-load-metadata
make test-native-ext2-vfs-disk-exec
```

Use the same seven pinned compiler variables and QEMU/QEMU_BINARY as the prior
bridge target, and select a fresh NATIVE_EXT2_VFS_DISK_EXEC_OUTPUT directory.
The dedicated ext2 syscall CI builds these compilers once and runs both the
baseline and the new composition. Local qualification does not imply a remote
CI run has completed. Optimized Python execution is explicitly refused.

The [evidence capsule](../validation/native-ext2-vfs-disk-exec-20261211/README.md)
preserves the formal metadata host-r2 and eight guest boots. Separate iteration
records retain the first serialized-build refusal, the corrected smoke, both
native build versions and the earlier host record. The first refusal occurred
before any VM: sorted JSON changed dictionary order, while the native objects
were valid. The corrected verifier binds standalone link order to frozen object
arrays and checks identity independently of dictionary order. Both saved-file
reread and sorted-JSON roundtrip pass. No HIA code change was needed for that fix.

The final DPL3 INT80 event only observes completion; it is not Linux exit.
The program is loaded at boot, not by a qualified execve syscall. VFS files
remain two private resident copies and every admitted bridge call stages the
whole mapped user page. Demand ext2 reads, persistent filesystem writes,
faultable usercopy, general process/address-space ownership, scheduling and SMP
remain open. Internal four-stage bridge counters are not dynamically observed.

At this qualified checkpoint, `all` builds the earlier kernel foundation. This path
has not yet admitted its fixed device buffers through the default physical
allocator's reservations, nor removed its qualification observer. Renaming this
fixture as the default kernel would not establish those missing contracts.
Full Linux acceptance remains **HOLD**.
