# Independent disk-to-CPL3 VFS review — 2026-12-11

**PASS: no blocking discrepancy found in the final frozen six-guest campaign.** Source, raw evidence and repository refs were not modified by the review. Only these new review records were authored.

The retained [report.json](report.json) has SHA-256 `2e70fdd2cf8b4275a1c5cc621726b1ab108d05f3fd310759c712789fbae23884`. The independently reread 1,954-file artifact manifest has SHA-256 `06c4e52961fbb8228940c6ae156879ce73c1faafc84ac7d2a8ac970558688c6a`. Complete identities, per-case hashes, model history, native text bindings and limits are in [independent-review.json](independent-review.json).

## Frozen scope

| New source | SHA-256 |
|---|---|
| `tests/ext2_vfs_syscall_build_support.py` | `d65d873b49e24397c4d0aa14a198143cc626f576e9a364faac288243c498f39b` |
| `tests/ext2_vfs_syscall_guest_support.py` | `3bf64e5702465fceb47cd8bca323fd0d206959035f9a239316c20b855aba0e44` |
| `tests/fixtures/x86_ext2_vfs_syscall.S` | `423eb80ccfa16d8278f18c79c67ead1d4f91d0be7da6686dada7774e6a58a1aa` |
| `tests/test_x86_ext2_vfs_syscall.py` | `6f038dcfeb74338f1a0951b6097d7f3af6b026fa326325829994654e0fb51ee9` |

This review recognizes only this freeze. A later native callback-bridge prototype is outside the result. The parser, importer and existing VFS owners retain their current native source contracts; this increment composes their actual disk-derived resident state with real CPL3 entry and return.

## Independent computation

A separate standard-library ext2/ELF decoder and FD/OFD byte model were used. The project's expected-call, fixture-window and VFS model helpers were not imported. Actual disk metadata, allocation bitmaps and pointer trees supplied file bytes; actual compiled syscall-plan bytes supplied request arguments.

| Observation | Independently checked |
|---|---:|
| Positive guests | PC/Q35 × 1/4 KiB: 4 |
| Missing-second-file refusals | PC/Q35 × 1 KiB: 2 |
| Actual CPL3 syscalls and returns | 88 / 88 |
| Returned file bytes | 3,193 per positive guest; 12,772 total |
| Complete canonical-state observations | 1,750,656 bytes |
| Complete private-arena observations | 1,106,688 bytes |
| User-page and neighbour observations | 1,130,496 bytes |
| Raw and completion frames | 29,120 bytes |
| Full user return-result pages | 24,576 bytes |
| Complete DMA reservations | 221,184 bytes |
| Complete disk snapshots | 25,165,824 bytes |
| Actual page-table entries | 18,432 |

All six disks were created and their VFS payloads authored after both boot images were frozen. Each actual QEMU blockdev path was matched to its retained disk. Every final disk remained unchanged and matched its entire snapshot. The canonical namespace explicitly maps `alpha`/`beta` to resident inode IDs 1/2; those IDs remain separate from ext2 inode numbers.

The positive sequence independently produced shared cursor positions 31 then 68. The 19-byte pread at offset 9 preserved the entire canonical state, including cursor 68. Seeking to EOF minus 17 then reading 64 returned exactly 17 disk-derived bytes; the next read returned zero. A seek result of **4,294,967,309** survived the full return path. High32-tagged legacy open normalized to syscall 2 while the original capture retained its full incoming number.

Closing, EBADF, reopening and ENOSYS matched the model. Final descriptor generations were `[4,2,2,0,0,0,0,0]`; OFD generations were `[13,3,0,0,0,0,0,0]`. All descriptions were retired, both inode generations remained 1, and every inode/pin byte was preserved. Each missing-second-file case retained all 9,024 canonical bytes as zero and entered no user code.

## Entry, native code and memory ownership

The review matched each actual raw160 capture, saved128, packet224, arena4192, canonical9024 and user4096 observation. Native frame-adapter operation 1 changed only full-width RAX in raw160, and the callback returned that same frame pointer to the locked native terminal. Actual CPL3 registers, CS/SS, RSP, RCX/R11, GS bases, IF/DF and six callee-save registers matched. One completion-only INT80 hardware event was independently decoded per positive guest.

All **169 outer and 167 native source snapshots**, 12 root tools and seven existing compiler profiles were reread. The existing gate32 admitted 26 ordinary objects with 57 ABI records and 36 external rel32 relocations. Six entry/snapshot objects were separately bound. Both ELF64/ELF32 forms of both images contain the exact **1,024,285 native text bytes** from all 32 objects. Every declared relocation, ten assembly CALL targets/continuations, the SYSCALL instruction and completion INT80 were independently decoded.

The five complete outer physical intervals, including external guards, are:

| Region | Start | End, exclusive |
|---|---:|---:|
| load-0 | `0x100000` | `0x1fd000` |
| load-1 | `0x1fd000` | `0x29ae78` |
| dma-with-guards | `0x3fffe0` | `0x409020` |
| context-with-guards | `0x4fffe0` | `0x500120` |
| snapshot-with-guards | `0x7fffe0` | `0xc00020` |

All 42 resident regions were also checked for containment and separation. Actual page-table bytes, CR3/CR0/CR4 and MSRs matched. User code at VA `0x40000000`, results, stack and the two copy-window pages use five distinct low physical pages. Canonical state, private reply storage, DMA, snapshot and the high LSTAR alias remain supervisor-only.

The snapshot's left guard at `0x7fffe0` needs its own mapping because the copy page table replaces the 6–8 MiB large page. Final `copy_pt[511]` maps physical `0x7ff000` as supervisor RW/NX. The independent walker checked every page and endpoint of all outer intervals, including this guard.

## Qualification limits

The whole **fully mapped user4096 page is eagerly staged in and out on every syscall**, including zero-count, EOF and refused calls. Preserved bytes do not prove absence of user-memory accesses or stores. **Faultable/general usercopy and no-touch-on-zero are not qualified.**

Subsequent reads use private resident inode copies. This result does not install an ext2 mount or ongoing ext2 backend. The CPL3 workload directly exercises legacy open, read, pread64, lseek, dup, close and unsupported number 39; it does not qualify every linked syscall or direct CPL3 openat. CLOEXEC state is observed, but exec is not composed.

One BSP, synchronous exclusive ownership, stable mapped memory and no scheduling/nested syscall remain prerequisites. Generic process ownership, SMP, DMA release, persistent writes and default-kernel integration remain outside scope. Internal leaf-entry counts and a general mixed-privilege linker were not independently qualified. No VM, provider execution or earlier qualification campaign was rerun by this review.
