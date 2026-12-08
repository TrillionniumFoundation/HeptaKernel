# Native Linux-number I/O after actual exec

The Linux-number entry now runs after actual file-backed exec. A CPL3 program
issues `read`, `write`, `pread64` and `pwrite64` with the full RAX value
`0xa5a55a5a00000000 | syscall_number`. The new native HIA request copier first
preserves the complete captured request in a separate working buffer. The
existing `native_linux_vfs_io_dispatch` then normalizes that copy and calls
the existing strict router and original I/O providers.

The original raw 160-byte capture and saved 128-byte register block remain
unchanged. In the normal campaign the entry sees the nonzero high bits in its
actual input, and its complete output differs only at request bytes 4–7.

## Native request copy and retained transport

`src/x86_vfs_request_copy.hepta` exports
`native_vfs_request_copy(readbuf,mutbuf) -> u32`. Both views must be exactly
128 bytes; other lengths return 1 before content access. A valid shape copies
all 128 bytes and returns zero. It uses the existing borrowed-view compiler
and changes no compiler lock. The caller must supply accessible, stable views
and keep the destination disjoint from the source.

The fixture has one separate, guarded mutable request. The assembly transport
passes the saved view to this HIA copier, then passes the working copy, user
window and full canonical state to the HIA Linux-number entry. HIA alone
copies and normalizes the operation's working request; independent assembly
observers copy bytes only into their separate records. The outer assembly
dispatcher classifies only the four I/O families by low 32 bits so that the
actual unnormalized request reaches the HIA entry. Other dispatch routes
retain their original behavior.

Bootstrap, family routing, argument transport and independent observations
still contain assembly. This is a bounded native integration, not an all-HIA
kernel claim.

## Completed local campaign

The final r3 campaign passed through the public Make target using the
unchanged locked compiler binaries and exact qualified QEMU executable.
It contains six PC/Q35 processes:

| Observation | Count |
| --- | ---: |
| Normal guest processes | 2 |
| Compiled incorrect controls detected | 4 |
| Actual file-exec publications, including controls | 6 |
| Raw captures in the normal pair | 142 |
| Native request-copy calls in the normal pair | 38 |
| Native Linux-entry calls in the normal pair | 38 |
| Those entry calls with nonzero raw RAX high bits after exec | 32 |

The raw capture, saved request, working-copy before/after images, copied
user bytes, entire 9024-byte canonical state, executable pin and selected
return frame are compared for each operation. The four supported syscall
numbers are all exercised after exec with the high-bit pattern. Sequential
and positional calls continue to share the same published state.

The request canaries are observed before and after the HIA copy and separately
before and immediately after every Linux-entry call. The dedicated guard
stream binds each 48-byte record to its call counter and working-request
address. This includes the last normal I/O at phase 69 and the last control
I/O at phase 47; no later call is needed to detect a damaged guard.

Eight additional native host calls check exact copy contents, both immutable
source and destination canaries, and seven malformed shapes. Each malformed
shape also runs in a separate child with inaccessible source and destination
addresses and must refuse without a fault.

The identical 3818-byte static ELF is also installed and actually executed on
Linux, after 37 raw setup calls. It issues the same high-RAX syscalls, checks
all results and preserved arguments/registers, and exits successfully. The
complete final file bytes agree. This establishes agreement for that actual
workload, not all Linux syscall-number or memory-management behavior.

## Independent compiled controls and object binding

Both controls use separately compiled HIA code selected only after a real
exec publication. Both native functions return normally; the controlled
program subsequently reaches the exact expected CPL3 `UD2`:

- `skip-normalization` omits the four high-byte writes. The unchanged strict
  router receives the high-RAX value and returns `ENOSYS` at phase 47. The
  observer records the unchanged working request and unchanged file state.
- `copy-clear-r10` incorrectly changes request byte 64 to zero in the copy
  helper. The first post-exec positional read therefore uses offset zero
  and returns `\x7fELF` instead of the expected `ELF\x02`. It still returns
  count four. The independent observer attributes the exact copy-byte and
  user-byte differences while the original raw R10 remains one.

The normal static bundle has five native HIA objects, eight interface records
and three call relocations: copy helper, Linux entry, strict router and the
two I/O providers. The entry control adds one object, two records and one
relocation. The copy control adds one object and one record.

For each actual static guest link, the native prelink gate and GNU linker
consume the same sealed object snapshots. Their bytes must match the
recorded native compiler outputs. The final machine code is fully compared,
allowing only each declared PLT32 operand to change to its exact linked HIA
target. Original object evidence is reread after linking. Production provider
bodies and the original strict entry contract are unchanged.

## Reproduction and evidence

```sh
make test-guest-native-linux-vfs-io \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/syscall-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  QEMU=/path/to/qualified/qemu-system-x86_64 \
  QEMU_BINARY=/path/to/qualified/qemu-system-x86_64
```

The output directory must be new. Override it with
`NATIVE_LINUX_VFS_IO_GUEST_OUTPUT`. The dedicated workflow bootstraps the
fixed compiler sources and includes both host and guest targets. The local
campaign used restored binaries whose complete identities and qualification
receipts match those locks; it does not claim a new local bootstrap or a
successful remote CI run.

The [receipt](../validation/native-linux-vfs-io-guest-20261208/receipt.json)
binds the complete r3 campaign, input sources, compiled objects, images and
all frame/state/copy/guard/process/trace streams in
[qualified-artifacts.tar.xz](../validation/native-linux-vfs-io-guest-20261208/qualified-artifacts.tar.xz).
Its compressed file index records every member's length and SHA-256; every
member was read back in full through the archive.

Earlier r1 and r2 passed their then-current checks. Independent review found
that their final entry call lacked an immediate post-entry canary observation.
Those historical reports and observer source are retained as such; they are
not presented as final guard evidence. The fresh r3 campaign adds and checks
the dedicated guard stream for every call, including the last one.

A fresh Make-target run from the integrated tree also passed all six guest
runs, including 142 positive raw captures, 38 native copies and 38 native
Linux-entry calls, with 32 high-RAX calls after actual exec. The
[integrated receipt](../validation/native-linux-vfs-io-guest-20261208/integrated-receipt.json)
binds the source inputs, report and 580 fully reread archive members; the
[complete integrated originals](../validation/native-linux-vfs-io-guest-20261208/integrated-originals.tar.xz)
preserve every raw stream from that independent rerun.

General faultable copying, arbitrary process and memory ownership, concurrent
VFS operations, full syscall dispatch and the remaining architecture and
driver requirements remain open. Full Linux acceptance remains **HOLD**.
