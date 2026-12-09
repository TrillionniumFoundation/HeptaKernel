# Native close_range over the canonical VFS owner

`src/x86_vfs_close_range_syscalls.hepta` implements x86-64 syscall 436 over the
existing exclusive eight-FD, eight-OFD, two-inode graph. The pinned ordinary HIA
compiler emits the complete machine code directly. The operation accepts the
same saved128/reply96/state8992 ABI as the lifecycle owner and can therefore be
called by the common native dispatcher without an assembly-side FD loop.

This is a bounded kernel implementation. Linux `close_range` with a shared
process table, `CLOSE_RANGE_UNSHARE`, arbitrary descriptor counts, concurrent
close/open, and general filesystem final-release effects remain unfinished.
The whole-target acceptance result remains `HOLD`.

## Contract

| Input or result | Meaning |
| --- | --- |
| Saved word at offset 0 | Exact normalized syscall number 436 |
| Saved word at offset 24 | RDI, first descriptor; low unsigned 32 bits |
| Saved word at offset 32 | RSI, last descriptor; low unsigned 32 bits |
| Saved word at offset 40 | RDX, flags; low unsigned 32 bits |
| Flags 0 | Close each live descriptor in the inclusive range |
| Flags 4 | Set FD_CLOEXEC on each live descriptor in the inclusive range |
| Flags 2 or 6 | Handled `-EOPNOTSUPP`; table unsharing is not implemented |
| Unknown flag bits or first greater than last | Handled `-EINVAL` before state inspection |
| Malformed canonical graph | Handled `-EIO`, state unchanged |
| Exhausted close generation | Handled `-EOVERFLOW`, state unchanged |
| Bad view length or another syscall number | Return status 1; every buffer unchanged |
| Handled result | Return status 0; signed 64-bit result in reply word 0, 88 zero bytes |

The three supplied views must refer to valid disjoint storage for their exact
lengths. The caller must hold exclusive authority over the graph throughout the
call. No trap recovery, alias admission, task-table ownership or lock primitive
is added by this operation. An external executable pin remains separate; closing
a descriptor does not truncate or otherwise modify the pinned inode.

Argument validation precedes graph reads. The complete graph is then validated,
including every FD's generation-bound flag sidecar, modes and reserved word,
all OFD reference counts and inode identities, and both file sizes. Even a range
with no live descriptor is refused if the supplied graph is corrupt.

Before closing, a read-only pass proves enough generation space for every
selected descriptor and the **sum** of selected aliases of each OFD. The
publication loop cannot encounter a late headroom refusal. Each closed FD
advances its generation and matching sidecar tag, clears its object/mode/flags,
and drops one OFD reference. Closing the last alias clears the OFD's inode,
cursor, mode and status flags. Other aliases preserve their shared cursor and
inode contents. All inode bytes remain unchanged.

CLOEXEC changes only live FD flag words; it neither advances identity generations
nor touches OFDs. Linux's bitmap implementation may also set bits corresponding
to vacant slots; the canonical representation requires vacant flags to be zero.
The live-descriptor result agrees, and later ordinary FD installation resets its
flags according to that operation. This does not claim byte-for-byte equivalence
with Linux's private fdtable representation.

Finite generation refusal is an internal identity contract, not a claimed Linux
close error. It prevents identity wrap and partial mutation in this bounded owner.
`CLOSE_RANGE_UNSHARE` is deliberately exposed as unsupported, including when a
particular caller happens to have an unshared table.

## Native and Linux qualification

Run with the exact ordinary compiler in `compatibility/hia-toolchain-lock.json`:

```sh
make -f Makefile -f tools/vfs_close_range.mk test-vfs-close-range \
  HEPTA_COMPILER=/absolute/path/to/native-compiler \
  NATIVE_VFS_CLOSE_RANGE_OUTPUT=/absolute/path/to/new-output-directory
```

The output directory must be new. The campaign compiles the checked-in HIA twice
with empty `PATH`, compares object, shared-library and loaded executable text,
and verifies that inspecting an object did not mutate it. The HIA source's
canonical graph validators and byte helpers are checked against the lifecycle
owner, with only the `lc_` to `cr_` prefix rename.

The independent byte-level oracle covers all 256 FD occupancies with shared and
independent OFDs, inclusive unsigned ranges, all argument registers, high-word
narrowing, holes, complete table closure, idempotence, malformed graphs,
per-descriptor and cumulative OFD generation exhaustion, and persistent mixed
CLOEXEC/close traces. A separate pure `model_range` transition supports callers
using the existing VFS model and leaves its input object unchanged.

Protected-memory calls place views against actual inaccessible pages, make the
request read-only, use read-only state for no-op/error results, and make trailing
inode pages read-only during successful close/CLOEXEC calls. Invalid arguments
are also tested with an inaccessible state address, proving that argument
precedence does not secretly depend on loading the graph.

The independent Linux worker creates real ordinary files and aliases at reserved
FDs 64–71, invokes raw syscall 436, and observes results, descriptor existence,
CLOEXEC flags, shared offsets and file bytes. Only flags 0/4 and invalid flags
are compared for equivalence; unsupported UNSHARE remains separately qualified
as a native refusal. The report records the actual host kernel. Host execution
is **not** labeled as execution of the pinned Linux 7.3.4 baseline.

Pinned source inspection is retained independently under
`validation/native-vfs-close-range-20261209/upstream/`. Exact `fs/file.c` and
`include/uapi/linux/close_range.h` bytes are bound to commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, their Git blob IDs and SHA-256 hashes.
This confirms the baseline's unsigned arguments, recognized flags, argument
validation order and inclusive range behavior. It does not replace a run of the
pinned kernel.

Eleven separately compiled incorrect HIA variants must be detected, including
exclusive-upper-bound, missing-lower-bound, wrong register, missing low-u32
conversion, skipped graph validation, skipped cumulative headroom, stale FD
object/tag, incorrect reference count, incorrect CLOEXEC and failed final-close
reclamation. These finite tests establish this contract only.
