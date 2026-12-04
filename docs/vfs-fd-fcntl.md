# Native descriptor duplication with coordinated descriptor flags

`src/vfs_fd_fcntl.hepta` implements `F_DUPFD`, `F_GETFD`, `F_SETFD` and
`F_DUPFD_CLOEXEC` in one native HIA entry. Duplication selects the lowest
available descriptor and initializes its generation-bound flag sidecar in
the same accepted call. A descriptor reused after the existing native close
therefore receives fresh flags without a host-side sidecar reset.

## State and calling convention

The entry uses the existing HIA three-buffer SysV ABI: read-only request,
mutable reply and mutable state, each represented by pointer and byte length.
The caller provides disjoint, stable buffers and exclusive ownership for the
entire call. Stores are ordinary sequential byte stores; synchronization and
publication to another CPU belong to the caller.

State comprises `N` existing 32-byte descriptor rows followed by `N` 16-byte
flag sidecars, where `0 <= N <= 64`. `N` is derived from the exact state
length, which must be a multiple of 48 and at most 3072. Each descriptor row
contains four little-endian u64 words:

| Offset | Word |
| --- | --- |
| 0 | Descriptor generation |
| 8 | Shared object identity; zero for a vacant row |
| 16 | Access mode, 1–3 for live rows and zero for vacant rows |
| 24 | Reserved, required to be zero |

The matching sidecar at `32*N + 16*fd` contains generation and flags. A live
source must have the same generation in its descriptor and sidecar and flags
of zero or `FD_CLOEXEC` (one). A vacant destination's old sidecar may be
stale, including flags left by a previous lifetime: successful duplication
overwrites both words. Other live descriptors' sidecars remain untouched.

The request is exactly 32 bytes: raw fd, raw command, raw argument and
expected source generation, all little-endian u64. fd, command and argument
use their low 32 bits to match this x86-64 syscall-72 profile. The expected
generation retains all 64 bits. Negative low-32-bit duplicate minima cannot
fit the bounded descriptor table and return `EINVAL`.

The reply is 40 bytes: status, signed errno represented as u64 two's
complement, value, generation and object identity. Successful operations are:

| Raw command after narrowing | Operation | Value | Generation/object |
| --- | --- | --- | --- |
| 0 | `F_DUPFD` | Lowest free fd at or above argument | New destination generation / shared object |
| 1 | `F_GETFD` | Descriptor flags | Zero / zero |
| 2 | `F_SETFD` | Zero; writes `argument & FD_CLOEXEC` | Zero / zero |
| 1030 | `F_DUPFD_CLOEXEC` | Lowest free fd at or above argument | New destination generation / shared object |

`F_DUPFD` initializes the new flags to zero even when the source has
`FD_CLOEXEC`. `F_DUPFD_CLOEXEC` initializes them to one. Both duplicate the
source's shared object identity and access mode, increment the destination
generation and bind its sidecar to that new generation. Descriptor flags
remain independent between aliases of the same object.

## Admission and refusal behavior

An output shorter than 40 bytes returns status 1 with no memory writes.
Malformed buffer lengths, encountered descriptor shapes or the selected
source sidecar return status 2 with zero reply payload. Runtime errno cases
return status zero, negative errno and zero value/generation/object fields.

The entry validates the source row and expected generation before interpreting
the command. A missing, vacant or stale descriptor returns `EBADF`, including
when the command is also unknown. An unsupported command returns `EINVAL`
after source admission. For supported commands the live source sidecar must
also be valid before flags or duplication are processed.

Duplication validates each descriptor row encountered from the minimum and
stops at the first vacancy. A minimum outside the bounded table returns
`EINVAL`; an occupied suffix returns `EMFILE`. The first vacancy must have
generation less than `UINT64_MAX-1`, preserving one further generation
increment for close. A terminal first vacancy returns `EOVERFLOW` and is not
skipped in favor of a higher fd. Refusal preserves the complete state. All
checks precede the first state store.

## Independent validation

Run with the pinned standalone HIA compiler:

```sh
python3 -I -S -B tests/test_vfs_fd_fcntl.py /path/to/native-compiler build/fcntl-native
```

The independent tuple model checks complete request, reply and state bytes,
including unaligned canaries, malformed extents, full 64-bit generations,
terminal vacancies, unknown commands, flags and stale sidecars. Protected
pages cover the last descriptor and last sidecar as well as refusal without
reading inaccessible request/state buffers.

The Linux comparator issues actual raw syscall 72 with nonzero high register
halves, reserves a private descriptor suffix under a temporary resource limit,
compares exact returned fd/errno and observes real per-descriptor flags and
shared file offsets. Histories alternate both duplication variants, mutate
alias flags independently and close/reuse the same numeric fd. Native close
executes on the descriptor prefix; the stale sidecar is retained until the
next genuine HIA duplicate initializes it. A terminal-generation history
checks the final allowed duplicate/close and subsequent refusal.

Compiled mutation controls cover missing CLOEXEC, retained flags, stale
sidecar generation, source-sidecar validation, flag masking, lowest-index
selection, errno ordering, full-generation validation and close headroom.
The test binds the loaded shared-library text to the original HIA object and
rebuilds identical object bytes with an empty `PATH`.

This component supplies the four bounded operations and coordinated duplicate
publication under exclusive ownership. Guest syscall routing, exec-time
descriptor closing, new open/install sidecars, concurrent FD/OFD lifetime
management and the remaining fcntl commands retain their existing obligations.
The whole Linux acceptance ledger remains unchanged.
