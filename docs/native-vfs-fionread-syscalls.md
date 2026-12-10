# Native regular-file FIONREAD

`src/x86_vfs_fionread_syscalls.hepta` implements the regular-file `FIONREAD`
operation of x86-64 syscall 16 in native HIA. It resolves the canonical
descriptor, open-file description and inode itself, reads the inode size and
shared cursor, and writes the low 32 bits of their difference to the supplied
user page. A cursor beyond EOF can therefore produce a negative `int`; the
result is not clamped to zero. Cursor values beyond 32 bits retain Linux's
integer conversion behavior.

## Qualified contract

The three externally disjoint buffer views are the unchanged 128-byte captured
register frame, one writable 4096-byte user page corresponding to virtual
address `0x600000`, and the 8992-byte canonical file graph. They must remain valid
and exclusively owned for the call. The provider's return value is the raw
32-bit signed syscall result. It does not use the metadata providers' 96-byte
reply structure.

The syscall number is checked at full width; the file descriptor and ioctl
command use their low 32 bits, matching the Linux unsigned-int arguments.
Descriptor validity is checked before the command or user pointer. `FIONREAD`
is allowed for read-only, write-only and read/write regular-file descriptors.
The user pointer comes from RDX, offset 40 of the captured frame. Exactly four
bytes must fit in the admitted page, including an unaligned destination or the
last valid address `0x600ffc`.

The complete canonical graph, every generation, shared cursor and file byte are
unchanged. A successful call changes only the four destination bytes. Invalid
descriptors return `-EBADF`; invalid guest destinations return `-EFAULT` before
writing any byte. Malformed transport or graph state returns `-EIO`. This
bounded provider returns `-EOPNOTSUPP` for other ioctl commands and `-ENOSYS` for
other syscall numbers. It does not claim the general ioctl interface, device or
socket behavior, `O_PATH`, security hooks, faultable user-copy recovery,
concurrent file ownership, or a completed Linux syscall-table obligation.

The graph validators are exact names-only copies from the qualified scalar
owner. `tests/vfs_fionread_support.py` reconstructs and compares all ten helper
bodies before compilation; all of those helpers are read-only.

## Linux reference and actual observations

The pinned reference is
[Linux fs/ioctl.c at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/ioctl.c),
Git blob `1c152c2b1b67deb7c156ce513dea072aaa0ebdea`. Its regular-file case writes
the difference between inode size and file position through an `int` user
pointer, after the syscall has validated the descriptor. Non-regular and
anonymous-inode files follow a separate filesystem ioctl path.

The retained local native campaign passed:

| Check | Actual observations |
| --- | ---: |
| Independent complete-state and user-byte comparisons | 2,799 |
| Actual Linux raw syscall 16 comparisons | 1,332 |
| Protected-memory and inaccessible-refusal calls | 72 |
| Deliberately incorrect compiled HIA controls detected | 10 |
| Guest executions in this standalone campaign | 0 |

The Linux comparator uses actual memfd regular files reopened through
`/proc/self/fd`. It exercises all three access modes, append flags, duplicated
descriptors sharing a cursor, an independent description, unaligned and
end-of-page outputs, negative results, signed-maximum cursors, high register
bits, invalid descriptors and invalid user pointers. The complete output page,
file contents, file size and shared/independent offsets are compared or checked
for preservation. The report identifies the executing host kernel; this is not
a boot of the pinned Linux baseline.

The production source compiles twice with an empty `PATH` to identical native
objects. The suite compares object, shared-library and loaded `.text` bytes.
It then compiles ten separate incorrect HIA programs, including reversed or
clamped subtraction, eight-byte output, wrong inode, wrong user offset and
omitted graph admission, and detects each using actual execution. The initial
rejected source and compiler exit 2 are retained alongside the corrected run.

## Reproduction and evidence

```sh
python3 -I -S -B tests/test_x86_vfs_fionread_syscalls.py \
  --compiler .toolchain/compiler/native-compiler \
  --output build/native-vfs-fionread-host
```

The output directory must not already exist. The optional Make fragment is
`tools/vfs_native_fionread_syscalls.mk`.

`validation/native-vfs-fionread-20261210/` retains the full source input snapshot,
production and control source/object/shared-library bytes, raw guard-process
outputs, invocation record, complete report and rejected predecessor. Its
61-file archive was decompressed and compared against the per-file SHA-256
manifest before publication. The native source SHA-256 is
`adfc320ef3fc5dd84c2b97081a35850802c4946bb8a04e02a0cb1738fce8094d`;
the object SHA-256 is
`c89458fa8d0d9fa74bc2a6508e45378feba9932a19a3cf5b3288a52f40f56173`.

This evidence qualifies the standalone bounded provider. A common-router
composition and actual CPL3 guest path require their own retained executions.
Full Linux acceptance remains `HOLD`.
