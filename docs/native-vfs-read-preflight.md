# Native read admission before destination access

`src/x86_vfs_read_preflight.hepta` separates the existing sequential read
owner's admission decision from user-memory access and cursor publication.
Its native export returns a full-width admitted byte count or negative errno
and preserves the complete request and canonical file state. The default
unified router and qualified sequential owner are unchanged.

This component supplies the read side of the admission boundary introduced
by [write preflight](native-vfs-write-preflight.md). It does not copy bytes,
recover page faults or update a descriptor. Full Linux acceptance remains
**HOLD**.

## ABI and ordering

```text
vfs_read_preflight(request: readbuf, state: mutbuf) -> u64
```

The request is exactly **136 bytes**: saved128 and an opaque eight-byte
context suffix. The suffix is never read. The state is exactly **9024 bytes**,
including the original execution pin at bytes 8992–9023. The state parameter
retains the unchanged owner's `mutbuf` signature, but the entry and every
invoked helper have only `read,trap` effects. Physically read-only allocations
are exercised by the host campaign.

Admission checks these conditions in the retained owner's order:

1. Exact request and state lengths before payload access.
2. Low32 syscall number, accepting read number 0; other numbers return
   full-width `-ENOSYS`.
3. Low32 descriptor, addressed-slot shape and read permission.
4. Numerical user bound `address <= T` and `count <= T - address`, with
   the retained fixed profile `T = 2^47 - 4096`.
5. The profile maximum requested count of 4096.
6. Complete descriptor/OFD/inode graph, executable-pin identity and absence
   of an active writable description for the pinned inode.
7. Original shared cursor plus the requested count within `2^63 - 1`.
8. Available bytes from the current cursor to EOF, followed by the retained
   generation-headroom rule for a positive read.

Reads ignore O_APPEND. The admitted count is
`min(count, max(file_size - cursor, 0))`. A zero-byte request or EOF returns
zero without consuming generation headroom. A positive read requires room
in the OFD generation, because the eventual owner advances the shared cursor;
it does not require room in the inode generation, because reading does not
modify the file. Exhausted OFD generation retains the owner's `-EIO` result.

The function does not check whether the numeric user address is currently
mapped or writable. For example, a numerically valid pointer to a protected
page may receive a positive admitted count. A subsequent transport must
establish destination ownership and accessibility before publishing that
read's cursor change. Admission and a later transfer also require stable
single-owner state; this split is not a concurrency protocol.

## Native implementation and custody

The new entry invokes **17 read-only helper bodies** that are byte-identical
to the qualified `x86_vfs_exec_io_syscalls.hepta` owner. Its support module
walks the required helper closure, checks every complete body and rejects
write effects or stores. Only the entry selects read number 0 and the retained
read amount operation 3.

The locked borrowed-view compiler compiles the source twice with an empty
PATH and produces identical objects. The existing native prelink gate admits
one object, one ABI record and no relocations. Native admission and linking
consume the same sealed memfd bytes; the test resolves the exported symbol's
offset and checks the complete loaded `.text` before and after execution.
The public foreign-function result is 64 bits.

| Identity | SHA-256 |
| --- | --- |
| Source | `483410153384523170b9bf833fafda38cb0a09ec9fcd655a7a3bf433e6c2f015` |
| Native object | `503c27d6d350804b267fd8b2955b0abd5660cbc7b17a17dcf16b63dc2906d648` |
| Linked host object | `504025edf8e2022b9cbf9c76ce4840e5ed1ae20d23ec047944dd6bac5788bfe2` |
| Complete 20671-byte text | `77c95b129bad3ae266faf628803beffdef78c23932e6713045318f0cd94e29e1` |

## Executed qualification

The first complete campaign passes. Its
[retained originals and byte-verifiable archive](../validation/native-vfs-read-preflight-20261208/)
contain the source snapshots, compilation output, native prelink results,
complete directed inputs, Linux observations, guarded-worker output and
compiled-control evidence.

| Observation | Count |
| --- | ---: |
| Independent complete request/state/canary comparisons | 1858 |
| Cases within that campaign also compared with the unchanged native owner | 1083 |
| Actual Linux regular-file read comparisons | 960 |
| Protected-memory calls | 27 |
| Normally returning compiled incorrect variants detected | 12 |
| Guest executions | 0 |

The directed oracle decodes bytes into graph relationships and uses unbounded
Python arithmetic. It checks empty and full inodes, EOF and short reads,
append on readable descriptions, shared aliases, nonidentity FD/OFD/inode
placements, active executable pins, all represented access modes, malformed
graph and pin fields, maximal generations, exact shapes and error precedence.
The 1083 retained-owner comparisons use cloned state; the preflight's inputs
remain unchanged even when the original owner transfers bytes and advances
its clone's cursor.

The Linux comparator executes 960 actual `read` calls on host kernel
**6.18.64**, across represented access modes, append flags, file sizes,
cursors, counts and upper descriptor-register bits. Each Linux call uses a
separate real descriptor and valid destination. It checks the result, final
Linux cursor and every destination byte. These comparisons cover the stated
regular-file profile; they do not qualify the preflight's finite generation
policy or general inaccessible-memory behavior against Linux.

The 27 memory guards comprise 16 exact start/end calls with read-only input
allocations, six malformed-shape calls with inaccessible payloads, three
early number/FD refusals with inaccessible state, one inaccessible destination
and context-value probe, and one probe placing the actual opaque request
suffix in inaccessible memory. The last probe demonstrates that the suffix
bytes are not read; it is distinct from passing an inaccessible value there.

All 12 incorrect variants compile, link and return normally before detection.
They bypass permission, numerical bounds, count bounds, graph validation,
pin validation, active-writer validation, cursor bounds or generation bounds;
wrongly apply append to reads; wrongly require inode headroom for reads;
wrongly require headroom at EOF; or narrow the full-width EFAULT result.

## Reproduction

```sh
make test-vfs-read-preflight \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  NATIVE_VFS_READ_PREFLIGHT_OUTPUT=/path/to/fresh-output
```

The request/state allocations must remain stable and disjoint, and the
underlying graph retains eight descriptors, eight OFDs and two bounded
4096-byte inodes. General user copying, recoverable faults, partial-transfer
publication, process ownership and whole-kernel Linux compatibility remain
separate requirements. Local evidence does not establish a remote CI result.
