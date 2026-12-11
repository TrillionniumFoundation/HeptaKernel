# Disk-derived resident files through actual VFS syscalls

This separate guest connects native virtio and ext2 imports to existing VFS
owners through real CPL3 SYSCALL entry and return. It retains one synchronous
owner and a private resident filesystem. Default boot is unchanged.

## Composition

The importer initializes a zero 9,024-byte graph from two distinct disk files,
each at most 4,096 bytes. A configured 96-byte namespace exposes those resident
inode slots as `alpha` and `beta`. It is not a mounted ext2 pathname namespace.

The ordinary native graph has 26 objects: the existing 23-object common VFS
graph plus packet, staging and importer owners. Native gate32 admits 57 ABI
records and 36 rel32 calls. Six separately bound objects provide capture/return,
syscall setup, GS setup, frame adaptation, initial user entry and snapshotting.
The final 32-object graph does not claim a general mixed-profile prelink gate.

| Phase | Native implementation |
| --- | --- |
| Disk transport | Snapshot coordinator and original virtio driver |
| Resident files | Complete ext2 reader retained by the importer |
| User transition | Existing initial-user-frame and raw SYSCALL terminal profiles |
| Request | Frame adapter and `native_vfs_open_packet` |
| User data | `native_vfs_user_stage_in` / `native_vfs_user_stage_out` |
| Behavior | `native_linux_vfs_dispatch` and existing canonical owners |
| Full-width result | Frame adapter changes RAX in the original raw160 frame |

Assembly supplies boot/page tables, fixed view arguments, the callback call
sequence, user stimulus and observations. It contains no syscall-number
dispatcher or alternate filesystem. This composition performs no exec.
The saved view is 128 bytes, request 224 bytes and private arena 4,192 bytes.
Only the first 4,096 arena bytes hold user data; the 96-byte reply stays private.

**Every syscall stages the entire mapped 4,096-byte user page in and out.**
Zero-count/EOF cases establish state and visible-byte behavior, not absence
of user-page accesses. Resident disjoint roots, a stable writable user window
and exclusive ownership are required. Faultable usercopy is not qualified.

## Physical ownership

User code uses virtual `0x40000000`, observations `0x40001000`, stack top
`0x40003000`, and the copied user window `0x600000`. Their backing pages lie
inside the boot image below `0x3fffe0`, avoiding active DMA at
`0x400000..0x409000`, context at `0x500000` and snapshot at `0x800000..0xc00000`.
Import completion does not release or reset those device allocations.

Both ELF formats, complete PT_LOAD/BSS extents, all internal roots/stacks,
guards, six paging pages and aliases are checked. Code is user read-only and
executable; data/results/stack are writable and non-executable. Kernel terminal
entries remain supervisor-only. A supervisor RW/NX leaf maps the snapshot
left guard at `0x7fffe0`; the replaced copy-window PDE otherwise leaves it absent.

## Actual user sequence and results

The [source-bound evidence](../validation/native-ext2-vfs-syscall-20261211/README.md)
records six successful boots: four PC/Q35 positives across 1/4 KiB filesystems
and two second-file ENOENT refusals. Positives execute 22 actual syscalls each,
for **88 SYSCALL entries and 88 complete CPL3 returns**. Refusals preserve all
9,024 zero destination bytes and execute no user entry.

The sequence opens alpha with CLOEXEC, reads 31 bytes, duplicates its descriptor,
then reads 37 more through the shared cursor. A 19-byte positional read leaves
that cursor at 68. Seeking 17 bytes before EOF produces a short read, then EOF.
A full-width seek returns 4,294,967,309 before the alias resets the cursor.

It then opens beta through Linux low32 syscall-number normalization, reads all
3,073 bytes, and performs a zero-count positional read at the signed offset
limit. It closes the alias, observes EBADF, closes both files, reopens alpha in
the first free slot, reads 16 bytes and closes it. Syscall 39 receives the
bounded VFS router's ENOSYS; this is not full Linux getpid behavior. The tested
call numbers are `open(2)`, `read(0)`, `pread64(17)`, `lseek(8)`, `dup(32)` and
`close(3)`; additional common-router operations gain no new runtime credit.

| Complete observation | Compared bytes |
| --- | ---: |
| Canonical VFS state | 1,750,656 |
| Private arena | 1,106,688 |
| User page and neighboring page | 1,130,496 |
| Saved-register roots | 11,264 |
| Syscall packets | 39,424 |
| Raw capture/return frames | 29,120 |
| CPL3 results pages | 24,576 |
| DMA reservations | 221,184 |
| Native snapshots | 25,165,824 |
| Backing disks | 25,165,824 |

Six snapshots complete 49,152 native sector reads. All 3,072 paging entries
per boot, root guards, callee-save registers, stacks, IF/DF and GS descriptor
are checked. The report rereads 169 source inputs and 1,954 manifest artifacts.
Both boot images freeze before all six independent filesystems are authored;
no expected file payload is embedded into a guest image.

The first development smoke found the unmapped snapshot left guard described
above. The failure and correction are retained. The repaired smoke is separate
from the final six-boot campaign and adds no full-campaign execution credit.

## Reproduction and remaining scope

`make test-native-ext2-vfs-syscall` takes the compiler paths in
`tools/ext2_vfs_syscall.mk`. Seven unchanged profiles are required: Core,
kernel, views, subviews, disjoint views, raw SYSCALL capture and initial user
frame. The dedicated CI rebuilds each pinned executable before running the
guest. QEMU must match the retained 10.0.13 identity; launcher and executable
are separate inputs. Every output directory must be fresh.

`--smoke` is development-only and never grants full runtime qualification.
`--reuse-native-build` is permitted only with that option. Normal qualification
recompiles and freezes the complete source closure. Optimized Python is
explicitly refused. Retained local PASS is separate from pending remote CI.

Private imports retain the existing RAM-owner semantics. Per-read disk
routing, mounted namespaces, persistence, faultable usercopy, scheduling,
process ownership, SMP, exec composition and default boot remain open.
Full Linux acceptance remains **HOLD**.
