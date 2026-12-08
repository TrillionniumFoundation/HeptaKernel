# Native unified VFS: descriptor replacement

The third unified-router increment admits Linux numbers **33 (`dup2`) and
292 (`dup3`)** through the original-owner-bound native replacement adapter.
The complete linked bundle now contains nine objects. This page records its
local host qualification; the actual guest integration is a separate change.

## Entry and retained behavior

`native_linux_vfs_dispatch(mutbuf,mutbuf,mutbuf)->u64` still accepts exactly
224 request bytes, 4192 arena bytes and 9024 state bytes in three stable,
disjoint allocations. All three lengths are checked before payload access.
The router normalizes only saved RAX bytes 4–7 using the signed low 32 bits.
Unsupported numbers still return full-width `-ENOSYS` without accessing the
arena or state payloads.

Both replacement numbers use checked subviews of request `[0,128)`, arena
`[4096,4192)` and state `[0,8992)`. The three loans end before the caller reads
the complete u64 reply at arena offset 4096. The adapter's u32 transport
status is checked separately and is never used as the syscall result. All
4096 user bytes, the 96-byte namespace suffix and the 32-byte execution pin
remain outside the replacement provider's mutable views.

The imported `src/x86_vfs_replace_syscalls.hepta` is the exact adapter from
commit `3ed5ad404d4d7342ec6a8dd6c538337f7f3a00b2`. Its
`vfs_replace_syscall_support.binding()` relationship with the retained owner
is checked before compilation. The build adds only the borrowed-view header
and export declaration; the adapter body remains byte-identical. No owner
or replacement publication body changes in this router increment.

The adapter keeps low32 descriptor and flag decoding, dup3's invalid-flags
and same-descriptor precedence, descriptor-range checks, the original graph
validation and generation overflow rules. Same-descriptor dup2 preserves
all descriptor flags and generations. Replacing another descriptor shares
the source OFD, chooses the correct close-on-exec flag, adjusts reference
counts, and clears a replaced OFD only when its final descriptor reference
is removed. Shared-OFD replacement retains the original no-reference-change
case. These effects come from the retained provider.

The router now admits twelve syscall numbers: `0`, `1`, `3`, `8`, `17`, `18`,
`32`, `33`, `72`, `77`, `257` and `292`. Fcntl remains limited to commands
0, 1, 2 and 1030. The [previous eight-object version](native-linux-vfs-fd-extensions.md)
and [first seven-object version](native-linux-vfs-dispatch.md) retain their
own commits and evidence archives.

## Native build and evidence binding

The existing target uses the qualified Core, borrowed-view and checked-subview
compilers:

```sh
make test-linux-vfs-dispatch \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  NATIVE_LINUX_VFS_DISPATCH_HOST_OUTPUT=/path/to/fresh-output
```

The native prelink gate admits **9 objects, 17 ABI records and 8 call
relocations**. Every object is compiled twice with empty `PATH`. Its compile
receipt supplies the expected hash for sealed input admission. The native
gate, metadata inspection and linker consume the same memfd bytes with all
four seals set. Relocated text is byte-bound to the source objects and the
entire loaded text is checked before and after the campaign. The public
host call has a real 64-bit ctypes return type.

The successful actual Make run is frozen in
`validation/native-linux-vfs-replacement-20261208/`. Its receipt identifies
the command, exit status, source hashes, complete original evidence archive
and per-file manifest. The first run passed; there is no discarded failed
attempt for this increment. Prior increments' failure archives remain
unchanged, including the explicit Linux `SEEK_DATA` discrepancy.

## Host comparisons

| Observation | Count |
| --- | ---: |
| Directed full-root comparisons against separately compiled Core providers | 2138 |
| Directed comparisons additionally checked by independent Python graph/byte oracles | 1917 |
| Same-address persistent calls with both model and original-provider comparisons | 261 |
| Actual Linux calls in one persistent process, across all twelve routed numbers | 261 |
| Replacement calls within that actual Linux history | 48 |
| Additional Linux cursor/flag checks across all eight live or closed descriptors | 4176 |
| Calls with true start and end `PROT_NONE` guards and full accessible-page comparison | 44 |
| Malformed-shape calls with all root payloads inaccessible | 12 |
| Unsupported calls with arena and state payloads inaccessible | 3 |
| Compiled incorrect routers that returned normally and were detected | 20 |
| Invalid-loan sources rejected twice with exit 2 and empty stdout | 5 |

Replacement-specific directed groups cover 560 combinations of syscall,
low32 source/target descriptors and flags; 120 relation/field/generation
crossings; and six arbitrary private-pin tails. They include same-descriptor,
same-OFD, vacant-target, other-OFD and final-target-reference cases. A graph
model predicts every canonical state byte independently of the native
provider. The retained original Core object supplies a second comparison.
The full 224 request, 4192 arena and 9024 state bytes and all six external
canaries are checked after every call, including storage beyond each
provider's declared subview.

The fixed persistent prefix executes dup3 with close-on-exec, observes the
flag, replaces with dup2, observes the cleared flag, checks same-descriptor
behavior, and interleaves final-reference replacement with open, close,
shared-position I/O, ftruncate and duplicate-from-minimum. A seeded mixed
history follows using the same three allocation addresses. The Linux child
uses a real descriptor limit of eight and preopened high-numbered read-only
inode witnesses, so returned FD numbers are compared directly. Full u64
results, complete user pages, both complete files, all live cursors and flags,
and `EBADF` for every closed descriptor are checked after each operation.

The existing large positive seek and negative full-width errno comparisons
remain active. Linux comparisons retain the documented bounded profile:
nonnegative ftruncate lengths at most 4096, seek origins 0/1/2 and invalid
origin 5. Original-provider comparisons still include origin 3 and oversized
truncate requests; this change adds no new seek or capacity semantics.

Four additional runtime controls omit dup2, omit dup3, expose all 9024 state
bytes to the 8992-byte adapter, or return replacement transport status instead
of its full reply. All twenty controls compile, pass native admission, link
from sealed objects and return normally before their wrong result or bytes
are detected. The eight retained provider objects in each control link are
bound to production compile receipts, with original paths rechecked after
the controls complete.

## Remaining scope

This is an exclusive-owner, eight-descriptor, two-inode, fixed-user-window
profile. The remaining exec and exit transport, arbitrary faultable user
memory, concurrent processes, wider syscall coverage and whole-kernel
requirements remain separate work. This host evidence does not claim guest
execution or remote CI execution. Full Linux acceptance remains **HOLD**.
