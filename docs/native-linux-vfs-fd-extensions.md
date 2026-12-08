# Native unified VFS: truncate and duplicate-from-minimum

This page records the preserved eight-object evidence. The authoring receipt
names local commit `752fcbe2f190c5695dc56131838bba20846b2d1d`; the independently
repeated public checkpoint is [dbb7392](https://github.com/TrillionniumFoundation/HeptaKernel/commit/dbb739257033c7de693089daca16e34ac83bdee2). The later
[replacement extension](native-linux-vfs-replacement.md) adds the retained
dup2/dup3 adapter to the same public interface.

The second unified-router increment adds the existing native `ftruncate`
provider and the existing `F_DUPFD`/`F_DUPFD_CLOEXEC` provider. The first
[seven-object version](native-linux-vfs-dispatch.md) remains separately
recorded and available to the guest campaign. This increment is a host-tested
eight-object bundle and does not claim guest execution.

## Preserved interfaces and bodies

The public entry remains `native_linux_vfs_dispatch(mutbuf,mutbuf,mutbuf)->u64`
with exact root lengths **224 / 4192 / 9024**. A malformed shape causes full
`-EIO` before any payload access. Accepted requests still change only saved RAX
bytes 4–7 for signed-low32 normalization. Full-width results, reply isolation,
loan termination before reading the parent arena, and all 32 pin bytes retain
their previous contracts.

| Added route | Existing native source | Views passed by the router | Result |
| --- | --- | --- | --- |
| `ftruncate`, number 77 | `src/x86_vfs_truncate_syscalls.hepta` | Saved request 128, arena reply 96, complete state 9024 | Transport status zero, then complete u64 reply at arena offset 4096 |
| `fcntl` commands 0 and 1030 | `src/x86_vfs_dupfd_syscalls.hepta` | Saved request 128, arena reply 96, canonical state prefix 8992 | Transport status zero, then complete u64 reply at arena offset 4096 |

The duplicate-from-minimum provider replaces the previous scalar/fcntl link
object. It already contains byte-bound copies of the previous `lseek`,
`F_GETFD` and `F_SETFD` bodies and delegates those requests to them. The new
build verifies the existing `vfs_dupfd_syscall_support.binding()` relationship
before compilation. The ftruncate provider is one additional object; its
existing canonical reader and pin adapters are checked by
`vfs_truncate_syscall_support.binding()`. Neither production provider body is
edited. Only its link profile and export declaration change.

Ftruncate receives all 9024 state bytes so its existing execution-pin checks
remain active. It preserves its original length, descriptor, permission,
graph and pin refusal order. The bounded inode capacity remains 4096 bytes;
requests beyond it retain the original `-EFBIG` result. The route neither
changes descriptor positions nor stores a result inside user memory.

Duplicate-from-minimum receives the 8992-byte canonical state prefix, leaving
the 32-byte pin outside its declared view. The original provider chooses the
lowest available descriptor at or above the low32 minimum, handles descriptor
and OFD generation limits, shares the original OFD cursor, and selects the
destination close-on-exec flag. Its retained `F_GETFD` and `F_SETFD` paths keep
their original smaller validation scope. Other fcntl commands retain the
provider's unsupported-command behavior.

## Qualification

At public checkpoint `dbb7392`, `build-linux-vfs-dispatch` and
`test-linux-vfs-dispatch` build this eight-object version. On later commits,
the same targets use the current router and provider set. To reproduce these
historical counts, use that commit with the qualified Core, borrowed-view
and checked-subview compilers and a fresh output directory:

```sh
make test-linux-vfs-dispatch \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  NATIVE_LINUX_VFS_DISPATCH_HOST_OUTPUT=/path/to/fresh-output
```

All eight objects are compiled twice with empty `PATH`. The locked native
prelink gate admits **8 objects, 15 ABI records and 7 call relocations**.
Production compiler receipts provide the expected hashes for both production
and negative-control links. Every link uses the same immutable memfd payloads
for native admission, metadata reading and linker input. All four seals are
present, all linked text bytes are bound, and full loaded text is checked.

The completed local campaign records:

| Observation | Count |
| --- | ---: |
| Directed full-root comparisons with separately compiled original Core providers | 1380 |
| Directed comparisons also checked by independent Python graph/byte oracles | 1193 |
| Additional calls using the same three root addresses with model and provider comparison | 248 |
| Actual Linux raw syscalls across all ten routed numbers | 248 |
| Additional Linux cursor/descriptor-flag checks | 3376 |
| Calls with true start and end `PROT_NONE` guards and complete accessible-page comparison | 36 |
| Malformed-shape calls with all three roots inaccessible | 12 |
| Unsupported-number calls with arena and state inaccessible | 3 |
| Normally returning compiled incorrect routers detected | 16 |
| Invalid-loan sources rejected with exit 2 and empty stdout on both compilations | 5 |

New directed groups cover 192 low32 minimum/command/close-on-exec crossings,
108 shared and independent descriptor graphs, 270 truncate length/pin/FD
cases, and 17 duplicate graph or unread-pin corruptions. Ftruncate's byte
oracle independently decodes the canonical graph and pin and predicts every
modified inode byte. The original duplicate object model supplies the
lowest-free-descriptor and shared-reference expectations. All 224 request,
4192 arena and 9024 state bytes are compared, including caller-owned storage
outside each provider's shorter declared view.

The persistent history interleaves these operations with open, sequential
and positional I/O, full-width seek, flags, ordinary dup, close and reuse.
The Linux child retains the real eight-descriptor allocation limit and
preopened high-numbered read-only inode witnesses. Every Linux result, whole
user page, both complete files, live cursor and flag matches the native
call and independent model. The Linux comparison restricts nonnegative
truncate sizes to the retained capacity; oversized requests are checked
against the original provider and independent byte oracle. Linux
`SEEK_DATA`/`SEEK_HOLE` remain outside this owner subset; the earlier explicit
whence-3 discrepancy remains preserved in the first campaign's archive.

Four added controls omit ftruncate, return its transport status as the result,
pass only 8992 state bytes to bypass the original pin check, or route duplicate
commands to the lifecycle provider. All sixteen controls compile, pass native
admission, link from sealed objects and return normally before the comparison
detects a wrong result or bytes. The first attempt at the last control removed
the only use of an import and was correctly rejected by the compiler; its
failed run is retained. The corrected conditional control keeps the original
provider reachable for other commands and tests a real wrong-route execution.
The compiler rejection was never counted as a successful runtime control.

## Scope

This increment preserves the original eight-descriptor, two-inode and fixed
4096-byte user-window model. It does not implement new provider semantics.
Dup2/dup3 saved-register adaptation and subsequent guest integration are
separate increments. Arbitrary process memory, concurrent ownership, the
remaining VFS/syscall surface and whole-kernel requirements remain open.
Full Linux acceptance remains **HOLD**.
