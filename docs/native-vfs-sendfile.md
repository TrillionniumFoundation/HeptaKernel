# Native stream owner for x86-64 sendfile

Build and test the opt-in object on an x86-64 Linux host with the pinned Core compiler.

```sh
make -f Makefile -f tools/vfs_sendfile.mk test-vfs-sendfile \
  HEPTA_COMPILER=/absolute/path/to/hia-native-compiler
```

The build concatenates [six new HIA functions](../src/x86_vfs_sendfile.inc.hepta)
and the complete body of the [existing sequential owner](../src/x86_vfs_exec_io_syscalls.hepta)
after checking its SHA-256. The resulting ordinary Core unit exports
`f0(readbuf, mutbuf, mutbuf) -> u32`. The return value encodes a signed Linux
result. The caller supplies three stable, disjoint roots under exclusive ownership.

| Root | Bytes | Contract |
| --- | ---: | --- |
| Saved registers | 128 | Normalized RAX at 0, RDI output FD at 24, RSI input FD at 32, RDX offset pointer at 40 and R10 count at 64 |
| User window | 4096 | Writable working copy of the page starting at virtual address 0x600000 |
| State | 9024 | Eight FD slots, flag sidecars, eight OFDs, two 4096-byte RAM files and the existing executable pin |

The [pinned table](../tests/linux_reference/preadv_locked/arch/x86/entry/syscalls/syscall_64.tbl)
maps 40 to `sys_sendfile64`. The new path follows the regular-file branches
of [do_sendfile and rw_verify_area](../tests/linux_reference/preadv_locked/fs/read_write.c).
RAX must already be normalized. Other values pass to the unchanged read/write
entry. Both FD arguments narrow to 32 bits. A nonzero RDX must select eight
complete bytes in the working copy before descriptor processing. The provider
reads that offset instead of the source cursor, then writes it back after a
positive transfer. RDX zero selects the shared source cursor.

Graph, pin, access, range, append and generation checks precede all stores.
Positive transfers fill a sparse gap with zeroes, copy bytes within the state
root, update file size and publish each changed OFD generation once. With a
shared input/output OFD the output update also changes the input cursor. Two
distinct OFDs of one inode retain independent cursors. Zero and error returns
leave all three roots unchanged. Rewriting an unchanged offset on error and
faults during user copyback are outside the working-copy model.

## Host checks and remaining limits

The [test](../tests/test_x86_vfs_sendfile.py) independently rebuilds the native
object twice and compares its complete text with the linked and loaded text.
On Linux 6.18.64 the 1,151 directed calls agreed with the byte-level model.
Of those, 1,010 also agreed with real syscall 40 on memfds for result, offset,
both cursors, sizes and all visible bytes. Test FD and pointer values are
translated to live host handles and addresses. The remaining cases exercise
local policy only.

| Local policy | Calls |
| --- | ---: |
| Output capacity clipping or ENOSPC | 100 |
| Partial same-inode overlap returns EOPNOTSUPP | 32 |
| Local generation exhaustion | 5 |
| Offset outside the fixed page | 3 |
| Executable pin with a writable owner | 1 |

Additional checks cover six inaccessible malformed shapes, six guarded calls,
54 retained-dispatch comparisons, 15 malformed-state refusals and eight
separately compiled incorrect variants. The Core object SHA-256 was
`b3489600e0755e5aa45a4842336c253dc9f898a3d8ef7d301671ff3092159da1`.

No default dispatcher or image is changed. Guest entry, arbitrary user mappings,
copyback faults, pipes, sockets, concurrency, Linux accounting and notifications,
and execution on the pinned Linux 7.3.4 baseline remain open.
