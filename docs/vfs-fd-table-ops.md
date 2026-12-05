# Coordinated native close, dup2 and dup3

`src/vfs_fd_table_ops.hepta` implements three descriptor-table operations in
native HIA: close, dup2 and dup3. Each accepted mutation updates the descriptor
and its generation-bound flags together. This extends the shared state layout
used by [native fcntl](vfs-fd-fcntl.md), so a newly duplicated descriptor can
immediately be inspected or updated by that component, and native close clears
its flags without a fixture-side reset.

## Buffer ABI

The entry accepts three pointer/length pairs: read-only request, mutable reply
and mutable state. State is exactly `N*48` bytes, `0 <= N <= 64`, consisting
of `N*32` descriptor bytes followed by `N*16` sidecar bytes. Descriptor rows
are `(generation, object identity, access mode, reserved)`. Sidecar rows are
`(generation, flags)`. All words are little-endian u64. Live rows have nonzero
object and mode 1–3; vacant rows have zero object and mode. Reserved words are
zero. An admitted sidecar must match its descriptor generation; live flags are
zero or `FD_CLOEXEC`, and vacant target flags are zero.

The request is exactly six words, 48 bytes:

| Offset | Field |
| --- | --- |
| 0 | Raw syscall number: close 3, dup2 33, or dup3 292 |
| 8 | Raw source descriptor (`oldfd`) |
| 16 | Raw target descriptor (`newfd`) |
| 24 | Raw flags |
| 32 | Full expected source generation |
| 40 | Full expected target generation |

The first four fields are narrowed to their low 32 bits. Both internal
generation fields retain all 64 bits. Close ignores target, flags and expected
target generation. Dup2 ignores flags. Dup3 permits only zero or `O_CLOEXEC`
(`0x80000`), setting the destination's `FD_CLOEXEC` bit when requested.

The 40-byte reply is `(status, errno, value, generation, object identity)`.
Errno is a negative signed value represented in u64 two's complement.

| Operation | Successful reply payload after status/errno |
| --- | --- |
| Close | `0, old generation + 1, 0` |
| Dup2, same descriptor | `oldfd, current generation, current object` |
| Dup2/dup3, distinct descriptors | `newfd, old target generation + 1, source object` |

## State transitions

Close validates the live source and its sidecar, advances the generation,
clears object and mode, and writes the new sidecar generation with flags zero.
Closing generation `UINT64_MAX` returns `EOVERFLOW`. Closing generation
`UINT64_MAX-1` leaves a terminal vacant descriptor at `UINT64_MAX`.

Dup2 with identical source and target validates the live source, matching
sidecar and both expected generations, then preserves every state byte,
including its CLOEXEC flag and generation. This no-op remains valid at a
terminal live generation.

Distinct-descriptor dup2/dup3 accepts either a vacant or occupied target.
It validates both descriptor generations and the target sidecar, replaces
target object/mode with the source values, increments the target generation
once and resets its flags. Dup2 clears CLOEXEC; dup3 sets it only when
requested. Source state and flags remain unchanged. A target generation at
or above `UINT64_MAX-1` returns `EOVERFLOW`, reserving an increment for a
subsequent close. The operation does not decrement or reclaim the replaced
open-file description; its caller retains that lifetime responsibility.

## Error ordering and ownership

The Linux raw-syscall comparator verifies that dup3 returns `EINVAL` for
invalid flags or identical narrowed fd values before checking whether either
descriptor exists. For example, dup3 of `-1` onto `-1` returns `EINVAL`, while
dup2 with the same invalid descriptors returns `EBADF`. Dup2 ignores the raw
flags field. Unknown operation numbers return `ENOSYS`.

Out-of-range, vacant-source and stale expected-generation requests return
`EBADF`. A malformed buffer, encountered descriptor shape or admitted sidecar
returns status 2. Short output returns status 1 without accessing request or
state. Other refusals write a complete zero-payload reply and preserve the
entire state. All admission checks precede the first state store.

The internal expected-generation and sidecar checks are stricter than the
external Linux ABI. They reject stale caller-owned state instead of claiming
that Linux itself uses these generations. The caller supplies disjoint, live,
stable buffers and exclusive ownership throughout the call. The coordinated
stores are sequential; this component does not add SMP atomic replacement,
interrupt-safe publication or shared-open-description reclamation.

## Validation

```sh
python3 -I -S -B tests/test_vfs_fd_table_ops.py /path/to/native-compiler build/fd-table-native
```

An independent tuple model checks whole-state results, unaligned guards,
invalid lengths, error precedence, full generation width, stale sidecars,
occupied/vacant targets, no-op identity and generation exhaustion. Twelve
persistent traces execute 6144 state transitions with replay probes, retaining
the actual previous native output rather than resetting state between calls.
Protected pages cover the last descriptor and sidecar, plus inaccessible
request/state buffers on short and malformed refusals.

The Linux comparison uses real raw syscalls on a private descriptor suffix
under a temporary resource limit. It checks fd/errno, flags, same-fd no-op,
occupied replacement, close/reuse and shared file offsets. Replacing one alias
is also checked while another alias to the old file description remains
usable. Every live native result is inspected through the separately compiled
HIA fcntl implementation, and mixed native/Linux SETFD operations test the
shared layout. Nonzero high halves exercise raw-field narrowing.

Compiled controls target dup3 flags and same-fd policy, errno order, both
generation checks, target sidecar tags, close flag clearing, sidecar generation,
duplicate headroom and the dup2 no-op. Native object text is bound to the
loaded library, and an empty-PATH compilation must reproduce the same object.
The full Linux acceptance ledger and remaining syscall obligations are
unchanged.

The [canonical inode/OFD integration](vfs-guest-open-replace.md) now composes
this unchanged primitive with reference accounting and final OFD reclamation.
Its real CPL3 profile also mixes replacement with shared file I/O and truncate.
