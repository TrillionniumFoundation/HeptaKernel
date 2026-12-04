# Native close-on-exec sweep with release records

`src/vfs_fd_exec_close.hepta` closes every live `FD_CLOEXEC` descriptor in
one native HIA call. It first validates the complete supplied table and the
space needed for its result. Only after that preflight succeeds does it clear
the selected descriptors and their flag sidecars. Each close produces an
explicit record for the caller's subsequent open-file-description release.

## ABI

The entry accepts the established three pointer/length pairs: read-only
request, mutable reply and mutable state. The request is exactly one
little-endian u64 containing ABI version 1.

State has the same layout as [native fcntl](vfs-fd-fcntl.md) and
[close/dup2/dup3](vfs-fd-table-ops.md): `N*32` descriptor bytes followed by
`N*16` flag-sidecar bytes, with `N` inferred from the length and bounded by
64. A descriptor contains `(generation, object identity, mode, reserved)`;
its sidecar contains `(generation, flags)`. Every word is LE u64.

The reply starts with a 24-byte header:

| Offset | Word |
| --- | --- |
| 0 | Status |
| 8 | Signed errno represented as u64 two's complement |
| 16 | Number of closed descriptors |

Each closed descriptor adds a 24-byte record `(fd, previous object identity,
new descriptor generation)`. Records appear in ascending descriptor order.
The required reply size is `24 + 24*closed_count`, at most 1560 bytes.

## Complete preflight and state changes

The first pass checks every descriptor shape. Reserved words must be zero;
live descriptors have nonzero object and mode 1–3; vacant descriptors have
zero object and mode. Every live descriptor's sidecar must have a matching
generation and flags zero or one. Vacant rows and their sidecars remain
byte-for-byte unchanged, including a stale sidecar left by an older lifecycle
implementation.

Live descriptors whose flag is one are selected for closure. Each selected
generation must be less than `UINT64_MAX`, and the result buffer must have
space for all selected records. No result record or state byte is written
during this pass. Consequently, a malformed final row, stale final live
sidecar, exhausted final selected generation or insufficient result capacity
cannot leave earlier selected descriptors partially closed.

The second pass writes one release record per selected descriptor, advances
its descriptor and sidecar generation once, and clears object, mode and flags.
Other descriptors remain exact. A selected generation `UINT64_MAX-1` becomes
a terminal vacant row at `UINT64_MAX`. A non-selected live row at
`UINT64_MAX` is retained. A repeated sweep of the successful output closes
nothing and preserves every state byte.

Output shorter than the fixed header returns status 1 without accessing
request or state. Output too short for the complete release list also returns
status 1, with no reply or state writes. A malformed request, state extent,
descriptor or live sidecar returns status 2 and header `(2,0,0)`. A selected
exhausted generation returns status zero and header `(0,-EOVERFLOW,0)`.
Refusal headers leave the rest of the reply untouched. Success returns
`(0,0,closed_count)` plus the complete release list.

The caller provides disjoint, live, stable buffers and exclusive ownership
through both passes. No callback or external effect occurs between preflight
and mutation. The stores are sequential and require caller-provided
synchronization. The release list identifies the removed descriptor
references; the caller must subsequently apply the appropriate OFD reference
count and reclamation operations. Shared object identities can therefore
appear in multiple release records, while unflagged aliases remain open.

This is the descriptor-closing stage of a future exec path. The coordinator
must place it after fallible executable preparation and handle OFD releases;
the component itself does not load or commit an executable image.

## Independent checks and actual Linux exec

```sh
python3 -I -S -B tests/test_vfs_fd_exec_close.py /path/to/native-compiler build/fd-exec-native
```

The independent tuple model checks exact records, every state byte, untouched
rows, generation boundaries, shared aliases, malformed extents, late refusal
and dynamic output lengths. Persistent histories alternate genuine native
SETFD with the sweep and immediately repeat it to verify idempotence without
repairing state. Protected-page tests place the request, maximum table and
maximum reply against inaccessible neighbors, including an unaligned reply
one byte shorter than required.

The Linux oracle creates two owned memory-backed files and sixteen aliases in
a previously unused descriptor suffix. It sets real CLOEXEC flags, then
executes a new Python image through `subprocess` with `close_fds=False`.
The operating system applies the flags during actual exec. The observer in
the new image checks each owned fd for `EBADF` or survival and reads through
the surviving aliases. The parent checks that the reads advance the same
shared file-description cursors and that its own descriptors remain open.
The observed child closure set is compared to the native release records and
surviving rows. No simulated close loop substitutes for this exec operation.

Compiled controls test reversed flag interpretation, omitted closes, stale
tag acceptance, generation wrap, output-capacity rejection, wrong released
object, stale sidecar generation and an early state store before a late
preflight failure. The test binds the loaded library text to the native HIA
object and requires an identical empty-PATH rebuild. Full Linux acceptance,
guest execve and OFD reclamation retain their separate obligations.
