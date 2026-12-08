# Unified native Linux VFS dispatcher

This page records the first seven-object version and its preserved evidence.
The authoring receipt names local commit
`d68fe2df124a2492212e0862efa40d16dc1e3609`; its independently repeated public
checkpoint is [8bb3cb0](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8bb3cb0c53ba9d3eadafdafe1f862fca07098b54).
Use that public checkpoint to reproduce the seven-object version.
The later [descriptor and truncate extension](native-linux-vfs-fd-extensions.md)
adds existing providers while retaining the same three-root ABI and u64 result.
The current [dense-seek and status-flags composition](native-linux-vfs-dense-flags.md)
has eleven native objects and its own complete qualification; the seven-object
counts and historical limitations below describe this page's original version.

`src/x86_linux_vfs_dispatch.hepta` exports a native HIA function,
`native_linux_vfs_dispatch`, that selects the retained VFS providers through
checked subviews. It takes three mutable roots and returns the **full 64-bit
Linux result bit pattern**. The selected provider executes as native HIA code;
the router has no Python or assembly callback implementing file effects.

## Root and result contracts

| Root | Exact bytes | Contents |
| --- | ---: | --- |
| `request` | 224 | Saved-register working copy in bytes 0–127, original open namespace in bytes 128–223 |
| `arena` | 4192 | User-page working copy in bytes 0–4095, separate provider reply in bytes 4096–4191 |
| `state` | 9024 | Canonical descriptor/OFD/inode state in bytes 0–8991, retained executable pin in bytes 8992–9023 |

The caller owns three stable, mutually disjoint allocations. The original raw
syscall capture remains separate from the mutable request. The existing
providers interpret user addresses relative to their fixed numerical user-page
base, `0x600000`; the arena is the corresponding working storage. This bounded
interface does not implement arbitrary user-memory resolution or fault recovery.

All three exact lengths are checked before any payload load or store. A bad
shape returns full-width `-EIO` and changes no bytes. Otherwise the router
normalizes only request bytes 4–7 according to the signed low 32 bits of saved
RAX. Bytes 0–3 and 8–223 remain identical, including the complete namespace.
The same normalization happens before an unsupported number returns `-ENOSYS`.
Unsupported numbers cause no arena or canonical-state access or modification.

| Normalized syscall | Imported native provider | Declared subviews | Result handling |
| --- | --- | --- | --- |
| `read`, `write`, `pread64`, `pwrite64` | Existing `native_vfs_linked_io_dispatch` and its two unchanged providers | Request 128, user 4096, state 9024 | Explicitly sign-extend the original encoded u32 result |
| `openat` | Existing `vfs_open_syscalls` | Request 224, user 4096, state 9024 | Explicitly sign-extend the original encoded u32 result |
| `lseek`, `fcntl` | Existing `vfs_fcntl_syscalls`, including its retained scalar body | Request 128, reply 96, state 8992 | End all loans, require transport status zero, read the complete result word at arena offset 4096 |
| `close`, `dup` | Existing `vfs_lifecycle_syscalls` | Request 128, reply 96, state 8992 | End all loans, require transport status zero, read the complete result word at arena offset 4096 |

The `fcntl` subset is `F_GETFD` and `F_SETFD`; other commands retain the
provider's `-EOPNOTSUPP` result. The state prefix passed to scalar and lifecycle
providers excludes the pin. Every original provider body remains byte-for-byte
unchanged. The I/O and open providers retain their own execution-pin validation
and refusal precedence. Every route preserves all 32 pin bytes.

The reply is storage, not the u32 function status. In particular, a successful
`lseek` may return a positive value above `2^32`; the router and its ctypes
observer both use u64. Reply loans are ended before the parent arena is read.
The compiler retains the same-root loan exclusion rule, including disjoint
subranges of one root. Each call borrows at most one subrange from each root.

## Build and tests

The checked-subview compiler builds the new router. The previously locked
borrowed-view compiler builds the six retained objects: the strict I/O
dispatcher, sequential I/O, positional I/O, open, fcntl/scalar and lifecycle.
Changing a provider for this link adds only its profile/export declaration;
the body is checked against the existing source-binding helper.

```sh
make test-linux-vfs-dispatch \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  NATIVE_LINUX_VFS_DISPATCH_HOST_OUTPUT=/path/to/fresh-output
```

`build-linux-vfs-dispatch` builds only the seven-object bundle. Both commands
require fresh output directories, so a failed run cannot be relabeled by a
later successful run. Each object is compiled twice with an empty `PATH`.
The native prelink gate admits **7 objects, 13 ABI records and 6 call
relocations**. Compiler output hashes are bound to immutable Linux memfds
with all four seals. The gate, metadata readers and linker consume those
same sealed bytes. The existing observer verifies every linked text byte,
allowing only declared relative-call relocation fields to differ; it then
checks the complete loaded text. The public observer uses `ctypes.c_uint64`.

The completed host campaign records these bounded observations:

| Observation | Count |
| --- | ---: |
| Directed full-root comparisons against separately compiled original Core providers | 772 |
| Directed cases also checked by the independent object model | 619 |
| Additional persistent calls using the same three subject addresses, with provider and model comparison | 242 |
| True start/end `PROT_NONE` guard calls, including every accessible non-payload byte | 28 |
| Malformed-shape calls with all three roots inaccessible | 12 |
| Unsupported-number calls with inaccessible arena and state | 3 |
| Actual Linux raw syscalls across all nine routed numbers | 242 |
| Additional Linux checks of every live descriptor's cursor and flags | 3094 |
| Normally returning compiled incorrect routers detected | 12 |
| Invalid-loan sources rejected on both real native compilations | 5 |
| Guest executions in this host campaign | 0 |

Every host comparison observes all request, arena and state bytes. Ordinary
calls use three separate full-sized allocations with checked 64-byte canaries
on both sides of each root. Guarded calls put each payload against a real
inaccessible page boundary in both orientations and check the entire remaining
accessible pages. Observed returns include `4294967309`, `4294967315`,
`9223372036854775807`, and full-width negative errno values.

The persistent history interleaves open, read, write, positional I/O, seek,
descriptor flags, dup, close and reuse. The Linux comparison runs in a child
with a real eight-descriptor allocation limit. Read-only inode witnesses and
the report descriptor are opened above that limit before it is installed.
Thus actual Linux allocation returns the same lowest descriptor numbers as
the bounded model. Both complete files, the full user page, all live cursors
and flags are checked after every tested syscall. High RAX words vary across
actual Linux syscalls and native calls. This is local Linux 6.18.64 evidence,
not a remote CI execution claim.

The first Linux comparison correctly failed at `lseek(..., whence=3)`: the
retained owner returns `-EINVAL`, while Linux implements `SEEK_DATA` and
returned zero for that file. The original failed report, Linux history and
log are preserved in the evidence archive. The passing Linux comparison
uses `SEEK_SET`, `SEEK_CUR`, `SEEK_END`, and genuinely invalid whence 5;
native HIA and Linux receive the same value. The separate directed host
matrix continues checking the original owner's whence-3 refusal. No owner,
error oracle or original evidence was changed to claim `SEEK_DATA` support.

The twelve runtime controls independently truncate a 64-bit reply, return
transport status, zero-extend errno, omit number normalization, read the wrong
reply offset, overlap reply with user storage, pass the pin to a scalar owner,
overwrite the pin, omit pwrite/open/dup, or skip a request-length check. Each
compiles, passes the native prelink gate, links through sealed inputs, returns
normally and differs from the expected full return or buffers. A crash is
not accepted as a detected control. Each control's retained providers are
bound to the original production compile receipts before and after its link.
Compile rejection requires exit code 2 and empty stdout on both real compiler
executions; a compiler crash cannot count as rejection. It separately checks a
live parent read, use of an ended subview, parallel loans from one root,
writing a read-only subview and an unclosed loan.

## Remaining scope

This first bundle is qualified by the host campaign above. Guest staging and
execution are separate work and are not credited to this report. The retained
owner subsets remain bounded: `SEEK_DATA`/`SEEK_HOLE`, additional descriptor
operations, arbitrary memory, concurrency and the rest of Linux are not
implemented by this router. Full Linux acceptance remains **HOLD**.
