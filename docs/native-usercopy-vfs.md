# Native user-copy with resident VFS

The final campaign passes 52 PC/Q35 executions: 26 cases, 38 native copy calls, 38 commit calls and 22 recovered supervisor faults.

The native transport and unchanged HIA providers now compose admission, copying and prefix publication. Assembly still sequences these calls. General process ownership, native syscall coordination and full Linux acceptance remain open.

See [retained evidence](../validation/native-usercopy-vfs-20261210/README.md) and [transport contract](native-usercopy.md).

## Call order and state contract

| Operation | Admission | Copy | Commit |
| --- | --- | --- | --- |
| Write | `vfs_write_preflight(request,state)` | Admitted bytes from user into stage | `native_vfs_write_commit(request,stage,state)` |
| Read | `vfs_read_stage(request,stage,state)` | Staged admitted bytes into user | `vfs_read_commit(request,stage,state)` |

The resident roots contain 136 request bytes, 4,096 stage bytes and 9,024 state bytes. The user window is `[0x600000,0x602000)`. Resources and user backing are physically disjoint; VFS and mapping ownership remain exclusive and stable.

Nonpositive admission skips copying and commit. Positive admission becomes the actual copy count. Its returned prefix is stored at request offset128 before commit. Original syscall number, address and count remain intact. A first-byte fault after positive admission returns full-width `-EFAULT`; a partial copy publishes only its prefix. Read staging preserves the cursor and commit advances it only by the copied amount.

Invalid FD/mode, EOF and empty admission skip user access. A sixteen-byte request may admit eight bytes due to EOF or bounded capacity; the campaign verifies copying stops before an inaccessible next page. Sparse writes retain the existing RAM/shmem contract: after first-byte copy-fault recovery, commit can publish a zero-filled gap and extend inode size/generation without advancing the cursor. Ordinary append first-byte failure preserves file state.

## Image and execution evidence

Every run compares all 21,448 bytes of request/stage/state/user, full-width results, top-level call counts, twelve guards, six callee-saved registers, stack, flags, GS bases, control registers and PTE permissions. Fault traces bind the prefix to native RIP, CR2, error and copy registers. Physical aliases permit complete observation of inaccessible user backing.

The same sealed six ordinary objects enter prelink and final linking: eleven ABI records and five declared call relocations. Every text byte is bound with exactly those relocations applied. The privileged copier retains separate qualification; the ordinary view gate does not certify it.

Both ELF64 and loadable ELF32 bind all four initial roots to fixture bytes in unique allocated sections and RW identity load segments. Their file offsets must agree. Checks repeat before/after execution and final readback. Page alignment, physical extents and text/data separation are checked independently.

Single-BSP requirements remain: IF0, WP1, four-level paging, SMAP0, resident resources, no live red zone or nested/NMI/concurrent mapping changes. The fixture allocates a 262,144-byte stack; this is not a proved general kernel stack bound.

## Reproduce

Use qualified compiler directories and a fresh output directory. Core/views use Hepta pin `f33d8da316de8fdf27b504371f1a5310997ff548`; kernel/user-copy use `565ee9bb13c06e6aaf748611747617379b76c4c2`.

```sh
make test-native-usercopy-vfs \
  HEPTA_COMPILER=build/core-compiler/native-compiler \
  HEPTA_USERCOPY_COMPILER_DIR=build/usercopy-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=build/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=build/link-subviews-compiler \
  QEMU=/usr/bin/qemu-system-x86_64 QEMU_BINARY=/usr/bin/qemu-system-x86_64 \
  NATIVE_USERCOPY_VFS_OUTPUT=build/usercopy-vfs-guest
```

The driver retains and rereads sources, fixture roots, compiler identities, objects, images, observations and traces. Development case/board filters cannot receive full-campaign credit. CI reproduces the profiles and runs transport, observer and VFS campaigns.

Common-router adoption, native HIA coordination, process ownership, concurrent unmap, SMAP/SMP and complete Linux read/write remain open.

The subsequent [native HIA coordinator](native-vfs-usercopy-coordinator.md) removes this fixture's assembly call sequence under a separate privileged-view contract. Its own retained campaign qualifies that follow-on increment.
