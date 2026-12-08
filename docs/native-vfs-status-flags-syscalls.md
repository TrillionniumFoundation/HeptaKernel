# Native shared-OFD file status flags

`src/x86_vfs_status_flags_syscalls.hepta` implements saved-register `F_GETFL`
and a bounded `F_SETFL` for the existing canonical RAM-file graph. It is an
ordinary Core-v8 HIA source compiled directly by the unchanged locked native
compiler. The existing scalar, fcntl, descriptor-duplicate and I/O providers
remain unchanged.

This increment qualifies the provider on the host. Its report records **zero
guest executions**; integration of this entry into a native router or guest
needs separate evidence. The complete Linux acceptance remains **HOLD**.

## Interface and represented state

The function `vfs_status_flags_syscalls(readbuf,mutbuf,mutbuf) -> u32` accepts
three stable, mutually disjoint views under exclusive ownership:

| View | Exact size | Contract |
| --- | ---: | --- |
| Request | 128 bytes | Saved integer registers: number at 0, FD at 24, command at 32, argument at 40 |
| Reply | 96 bytes | Full signed/u64 result at 0; the other 88 bytes are zero |
| Canonical state | 8992 bytes | Eight descriptors/sidecars, eight shared OFDs and two bounded RAM files |

Incorrect lengths return status 1 without touching any view. Correctly shaped
requests return status 0 with the complete result in the reply. This provider
requires full syscall number 72; another full-width number yields `ENOSYS`.
The common Linux entry can apply its separate signed-low32 number rule before
calling it. FD and fcntl command use their low unsigned 32 bits. Only commands
3 and 4 belong to this entry; other commands yield its scoped `EOPNOTSUPP`.

Each 48-byte OFD begins at `384 + 48 * (object_id - 1)` and stores epoch,
inode identity, cursor, access, status flags and reference count. Access
1/2/3 corresponds to Linux `O_RDONLY`/`O_WRONLY`/`O_RDWR`. The retained graph
validators represent status flags **0 or O_APPEND (1024)** only. Descriptor
`FD_CLOEXEC` remains a separate generation-bound sidecar and is never changed
by this provider.

`F_GETFL` returns `(access - 1) | 32768 | append`: 32768 is the implicit
x86-64 `O_LARGEFILE` bit for this open-file profile. It is not Python's
platform-dependent `os.O_LARGEFILE` constant. Actual raw Linux fcntl calls
verify the exact value for all three access modes, aliases and independent
opens. The getter ignores its third syscall argument and does not mutate
the graph.

`F_SETFL` changes only `O_APPEND`. Bits outside the Linux SETFL mask are
ignored for these regular RAM files; they do not change access mode or
descriptor flags. The existing state cannot represent `O_NONBLOCK` (2048),
`O_DIRECT` (16384) or `O_NOATIME` (262144), so a request containing any of
those bits returns **EOPNOTSUPP without mutation**. These refusals are an
explicit profile limitation, not claimed matching Linux outcomes. Supporting
those flags requires extending the canonical representation and all consumers.
Append-only inodes, permissions for NOATIME, file leases and device-specific
flag callbacks are outside this profile.

## Validation and publication order

After shape/number/command admission, an FD outside the eight-slot table
returns `EBADF` without reading state. The entry validates the addressed
descriptor and sidecar, rejects a valid closed slot with `EBADF`, and then
validates the complete FD/OFD/inode graph before following the OFD. Corrupted
internal state returns `EIO`; these cases have no normal Linux counterpart.

The getter and setter both use the selected shared OFD. On a changed append
flag, the setter increments its nonwrapping epoch and writes the new flags;
it preserves every other byte. This invalidates retained staged I/O even if
the flag is changed away and back. A no-op succeeds without consuming an
epoch. A requested change at epoch `UINT64_MAX` returns `EOVERFLOW`. Epoch
exhaustion is an explicit internal bounded-state outcome, not general Linux
fcntl behavior. The stores assume stable exclusive ownership and do not
establish concurrent multiword atomicity.

Fourteen helper bodies for graph admission, byte readers/writers and reply
construction are retained from `x86_vfs_scalar_syscalls.hepta`, with only
function names changed. `tests/vfs_status_flags_support.py` reconstructs and
checks that exact source suffix. The new entry itself implements command
selection, status decoding and flag/epoch publication in HIA.

The pinned Linux reference for command narrowing and flag masking is
[`fs/fcntl.c`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/fcntl.c),
Git blob `9b71bc9d71d1591c16ed106384d6f07a18883d05`. Its `setfl` helper uses
an unsigned-int argument and limits mutation to the supported SETFL bits.
The actual host comparisons ran on Linux **6.18.64**, recorded separately
from the pinned 7.3.4 source reference.

## Completed qualification

| Campaign | Actual observations |
| --- | ---: |
| Directed complete-state oracle | 4,252 calls |
| Persistent flag/retained-owner history | 257 calls |
| Retained staged I/O after flag changes | 16 scenarios |
| Actual Linux comparison history | 173 calls |
| Additional live FD status/cursor/descriptor probes | 3,402 calls |
| Protected-memory campaign | 46 calls |
| Distinct compiled incorrect HIA implementations | 14 detected after normal return |

The byte-graph oracle and the persistent object model are independent of
native helper execution. Directed cases cover every FD, nonidentity OFD
placements, both inodes, all access modes, aliases, high register bits,
ignored flags, unrepresented flags, malformed graph fields and no-op/overflow
boundaries. Every request, complete reply and full state is compared.

The persistent and Linux campaigns execute unchanged native open/dup/close,
read/write and positional-I/O owners around the new flag operations. They
check append writes through aliases, `pwrite` append behavior with unchanged
shared cursor, separately opened OFDs, descriptor-flag independence, close
and reuse, exact file bytes and all live positions. Staged read/write/pread/
pwrite transactions are rejected after same-OFD and away-and-back changes,
but remain valid after no-op or independent-OFD changes.

Guarded execution places views at exact mapped boundaries, makes requests
and nonmutating state read-only, checks inaccessible state on early refusals,
and separately protects FD/sidecar and inode regions against writes. The
compiled controls exercise command/FD narrowing, mode and LARGEFILE decoding,
OFD identity, argument selection, graph validation, unsupported flags,
flag/epoch publication, cursor corruption, no-op mutation and epoch wrap.

The subject and every retained/control object are compiled twice with an
empty PATH and identical bytes. Objects have no undefined symbols. Linked
and loaded native text is compared byte for byte. Frozen source, test, lock
and tool hashes are reread before the final PASS.

| Native identity | SHA-256 |
| --- | --- |
| HIA source | `a2e29f191442b21f3e7651b21f6035d21e5efdf88e5987132afc72be6deebfb5` |
| Native object | `5605c03c469c8bfc261c5a4b5271b44c38409e7ec60ed47885ed179e3c135549` |
| 17,739 text bytes | `1bc00450dd8897e48a854ff029e2994f365edb06a778c54aed0289c6e4e0a2c3` |

The first campaign failed before native execution because its entry used a
duplicate block-argument name. The name was corrected. The second campaign
completed the normal checks and twelve controls but failed when an
unconditional-jump epoch mutant was refused by the compiler. The final
control instead changes the epoch comparison from `<` to `<=`, compiles,
returns normally and is detected at the overflow case. Both earlier FAIL
reports and frozen inputs remain preserved. Repeated successful subsets are
not added to the counts above.

The complete originals, manifests and final report are in
[`validation/native-vfs-status-flags-20261208/`](../validation/native-vfs-status-flags-20261208/).

## Reproduce

Until the optional include is adopted by a parent build, run its target with
both makefiles explicitly:

```sh
make -f Makefile -f tools/vfs_native_status_flags_syscalls.mk \
  test-vfs-status-flags-syscalls \
  HEPTA_COMPILER=/absolute/path/to/pinned/native-compiler \
  NATIVE_VFS_STATUS_FLAGS_OUTPUT=build/native-vfs-status-flags-fresh
```

General file status, concurrent ownership, complete syscall semantics and
the original 17 full-system gates, 422 syscall-table obligations and 347
source-family obligations remain pending. No coverage ledger is changed.
