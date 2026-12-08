# Native unified VFS: dense seek and shared status flags

The fourth unified-router increment admits `SEEK_DATA` and `SEEK_HOLE` for
the dense RAM-file policy and adds `F_GETFL` plus the represented `O_APPEND`
part of `F_SETFL`. These operations execute through the default native router
and interact with its existing shared-offset I/O, descriptor replacement,
truncate and open paths. This page records the host qualification. Full
Linux acceptance remains **HOLD**.

## Native routes and ownership

The entry remains `native_linux_vfs_dispatch(mutbuf,mutbuf,mutbuf)->u64` with
three mutually disjoint roots of exactly **224 / 4192 / 9024 bytes**. It
checks all lengths before payload access and normalizes only saved syscall
number bytes 4–7 to the Linux signed-low32 number. The public return remains
the entire 64-bit result, independently of a provider's u32 transport status.

| Route | Native provider | Admitted semantics |
| --- | --- | --- |
| Number 8 | `vfs_dense_seek_syscalls` | Existing SET/CUR/END, plus dense-file DATA/HOLE |
| Number 72, low32 command 3 or 4 | `vfs_status_flags_syscalls` | Shared-OFD GETFL and O_APPEND SETFL |
| Number 72, other commands | Retained fcntl/duplicate providers | Existing 0/1/2/1030 behavior and unsupported-command errors |
| Other admitted numbers | Retained providers | Read/write, positional I/O, close, dup, dup2, dup3, truncate and openat |

Both new routes borrow request `[0,128)`, reply `[4096,4192)` within the arena,
and state `[0,8992)`. They end all three loans before reading the reply
through the roots. The executable pin in state `[8992,9024)` is outside the
provider view and is compared unchanged. User-page bytes and the request's
namespace suffix remain outside these two providers' mutable views.

The new providers' bodies are exactly the separately qualified
[dense-seek source](native-vfs-dense-seek-syscalls.md) and
[status-flags source](native-vfs-status-flags-syscalls.md). The builder checks
their retained-owner bindings before adding the borrowed-view declaration.
Each object is compiled twice. Sealed memfd inputs bind admission,
inspection and linking to the same bytes, and the complete relocated and
loaded text is checked. The host composition contains **11 objects, 21 ABI
records and 10 call relocations**.

## Behavior and limits

For a valid descriptor, DATA returns a nonnegative offset below the file's
size; HOLE returns the file size. Either origin returns `-ENXIO` for an
offset at or beyond EOF, including a negative signed offset. All bytes below
size count as data, including zero-filled RAM bytes. The descriptor's shared
cursor and generation are published using the retained owner rules. This is
a dense-file contract and does not describe Linux sparse extent maps.

GETFL returns the represented access mode, x86-64 `O_LARGEFILE`, and current
`O_APPEND`. SETFL changes O_APPEND in the shared open-file description, so an
alias sees the change while a separately opened description retains its own
flags. Subsequent writes use EOF when append is set; clearing it restores
ordinary shared-cursor writes. Unsupported mutable flags explicitly return
`-EOPNOTSUPP` without publication. Complete Linux SETFL semantics remain open.

The twelve routed numbers remain `0,1,3,8,17,18,32,33,72,77,257,292`. The
fcntl command subset is now `0,1,2,3,4,1030`; seek origins are `0,1,2,3,4`.
The owner still has eight descriptors, two RAM inodes, finite generations,
exclusive access and a fixed numerical user window. This increment does not
close an entire syscall or whole-system obligation.

## Executed host qualification

The first complete integrated campaign passed. Its unchanged report, full
output tree, source snapshots and command log are retained in
[the evidence directory](../validation/native-linux-vfs-dense-flags-20261208/).

| Observation | Count |
| --- | ---: |
| Directed comparisons of complete roots against native Core providers | 3,686 |
| Directed cases also checked by independent graph/byte models | 3,465 |
| Persistent mixed calls at the same three addresses | 268 |
| Actual Linux calls in one persistent process | 268 |
| Additional Linux descriptor/cursor/flag probes | 4,288 |
| Exact start/end protected-memory calls | 52 |
| Inaccessible malformed-shape calls | 12 |
| Unsupported calls with inaccessible arena/state | 3 |
| Normally returning compiled incorrect routers detected | 25 |
| Invalid-loan programs rejected by the compiler | 5 |
| Guest executions in this host campaign | 0 |

Directed groups include 336 dense DATA/HOLE and empty-file cases, 1,080
shared-status/subset cases and 24 status-generation boundary cases. These
are subsets of the directed total. Every request, arena, state and external
canary is compared, including arbitrary nonzero executable pins. Persistent
history combines alias SETFL, actual append writes, flag clearing, ordinary
writes, descriptor replacement and retained operations.

The mixed Linux history can create sparse files, so that particular
comparison uses seek origins 0/1/2 and invalid origin 5. Its source and report
state this restriction. The directed unified matrix executes DATA/HOLE
unchanged, and the separate dense provider campaign supplies real Linux
comparisons on completely materialized files. The historical sparse-file
discrepancy remains preserved in its original evidence.

The controls include omitting the dense provider, misrouting GETFL or SETFL,
passing the pin tail to a provider, and returning transport status in place
of a full-width seek result. Each runtime control compiles, links and returns
normally before its wrong result or complete-state difference is detected.
Compiler refusals are recorded separately from those executed controls.

## Reproduction and identities

```sh
make test-linux-vfs-dispatch \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  NATIVE_LINUX_VFS_DISPATCH_HOST_OUTPUT=/path/to/fresh-output
```

The existing checked-subview workflow also requires the two standalone
provider campaigns before this integrated host gate. Their individual
reports and artifacts remain separate from the integrated counts.

| Artifact | SHA256 |
| --- | --- |
| Router source | `e028ab47663c89636f68d50a2d019ec7ac0f09daa4364050d27892d151e90877` |
| Complete loaded text | `114c6e871c4fe1296972b49a522d65787b0d49ff373b692241208ceca6b71e10` |
| Linked host shared object | `10ca6c0994f2b4a9fbdf0fffb36e58a8648f74abd39326ec8c7508080a64c49c` |

The separate [dense-seek guest](native-vfs-dense-seek-guest.md) and
[shared-status guest](native-vfs-status-flags-guest.md) supply actual-exec
evidence for this composition. Their counts are separate from this host
campaign. General faultable user copy, process and concurrent ownership,
persistent filesystems and the remaining Linux target remain open. A local
pass does not assert remote CI completion.
