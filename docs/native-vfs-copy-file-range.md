# Native x86-64 copy_file_range for the bounded RAM VFS

```sh
make -f Makefile -f tools/vfs_copy_file_range.mk test-vfs-copy-file-range \
  HEPTA_COMPILER=/absolute/path/to/hia-native-compiler
```

The opt-in build prepends [six HIA functions](../src/x86_vfs_copy_file_range.inc.hepta)
to the unchanged body of the [stream owner](native-vfs-sendfile.md). Its
saved128, writable page, canonical 9024-byte graph and signed u32 result ABI
are retained. The entry dispatches normalized syscall 326 and forwards other
numbers, including read, write and sendfile, to the existing stream entry.

| Saved register | Offset | Meaning |
| --- | ---: | --- |
| RDI | 24 | Low 32 bits of the input descriptor |
| RSI | 32 | Input offset pointer or zero |
| RDX | 40 | Low 32 bits of the output descriptor |
| R10 | 64 | Output offset pointer or zero |
| R8 | 48 | Full 64-bit requested count |
| R9 | 56 | Low 32 bits of flags, required to be zero |

The [pinned Linux source](../tests/linux_reference/preadv_locked/fs/read_write.c)
provides the order of descriptor, offset, flag, access, range and overlap checks.
Both descriptions must exist before either user offset can be used. Append on
the output returns EBADF. Unsigned addition overflow precedes signed offset
validation. Copy length is clipped to input EOF before overlap is tested, so
adjacent same-inode ranges succeed and any positive overlap returns EINVAL.

Offset pointers address complete eight-byte ranges within the page at 0x600000.
The provider snapshots both positions before changing storage, then publishes
the input result followed by the output result. The order also applies to
overlapping user offset words. Each null pointer selects that description's
cursor. A positive transfer advances only those selected cursor generations
and the output inode generation. A failed preflight changes no root.

## Host verification

[The test](../tests/test_x86_vfs_copy_file_range.py) recompiles the combined
source twice, compares object, linked and loaded text, and checks all three
buffers and canaries against an independent model. On Linux 6.18.64 all 1,206
cases matched the model. Of those, 1,139 also matched actual syscall 326 on
memfds, including both file contents, sizes, cursors, offset words and errors.
The remaining 67 cover local policy only, comprising 50 capacity limits,
eight fixed-window refusals, eight exhausted local generations and one
executable-pin conflict. The retained stream comparison covered 1,151
sendfile cases, 69 earlier checks and 12 guarded calls. Two additional calls
checked error precedence. All eight compiled incorrect variants were detected.

An initial comparison with input offset -2, output offset LLONG_MAX and count
one returned EINVAL locally and EFBIG on Linux. The fixed entry handles the
write limit before the negative input refusal, and an explicit compiled control
checks that ordering. The final Core object SHA-256 was
`173528c054e24d12fccd644844916fcebe755af57e5e3b660944fb576ba168f9`.

The fixed working copy and exclusive RAM graph do not model faults during
copyback, filesystem-specific cloning, cross-superblock rules, resource
limits, locking or notifications. Default image adoption, guest execution
and pinned Linux 7.3.4 execution remain separate work.
