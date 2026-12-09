# Native HIA readv/writev composition

The native_vfs_iovec_syscalls export performs the complete native x86-64
readv/writev call sequence in HIA. It imports the original canonical owner,
iovec planner, RAM transaction and existing sequential I/O admission.
Python and C remain qualification tools; neither implements this target call
sequence.

The earlier [vectored I/O profile](vfs-guest-iovec.md) supplies the unchanged
planner and transaction semantics. This composition replaces host/assembly
orchestration between those components. It still assumes an exclusive
eight-FD/eight-OFD/two-inode graph and one stable 4096-byte user snapshot at
virtual address 0x600000. Full Linux acceptance remains **HOLD**.

## Interface and private storage

The export takes (request:readbuf, arena:mutbuf, state:mutbuf) -> u32, with
effects(read,write,trap). Its exact root lengths are 224, 33264 and 9024 bytes.
The signed 32-bit return is a count or a negative error. The common router
extends this result to its public 64-bit return.

The request is read-only and supplies an already normalized syscall number:
19 for readv, 20 for writev. RDI, RSI and RDX are at saved offsets 24, 32 and
40. FD and iovec count narrowing remains in the original providers. The
adapter does not modify the saved request or use unused raw registers as
storage. It only lends the canonical first 8992 state bytes to the original
owner; the 32-byte execution pin remains read-only.

| Arena range | Size | Purpose |
| --- | ---: | --- |
| [0,4096) | 4096 | Owned user snapshot and final read result |
| [4096,4192) | 96 | Existing common reply, unchanged by vector calls |
| [4192,12584) | 8392 | Owner transaction |
| [4192,4240) | 48 | Transaction request header |
| [4240,8456) | 4216 | Owner preparation result |
| [4336,8456) | 4120 | Private RAM work inside the owner result |
| [8456,12584) | 4128 | RAM reply inside the transaction |
| [12584,20840) | 8256 | Imported vector plan and gathered payload |
| [20840,25048) | 4208 | Phase-one iovec request and copied RAM reply |
| [25048,29168) | 4120 | RAM request; its payload is reused as private flat output |
| [29168,33264) | 4096 | Private read preview |

Nested rows describe reused storage, not concurrent overlapping loans.
Every simultaneous sibling loan has statically disjoint offsets and extents.
Dynamic RAM-request and flat-output lengths are derived inside helpers whose
view parameters have already been established as separate. Every sibling loan
ends before its parent is accessed again.

The original checked-subview compiler deliberately refuses same-root mutable
siblings, including disjoint ones. A retained native compile refusal confirms
that the old profile cannot express this composition. The new source uses the
separately locked hepta.hia.program.disjoint.v1 profile. It preserves roots,
parent lifetimes and range checks; it does not relabel overlapping slices as
fresh roots. The previous compiler/profile locks remain unchanged.

## Call and publication order

The HIA adapter first constructs a private zero-count sequential request with
a valid window address and the caller's actual FD. The unchanged
vfs_exec_io_syscalls checks FD/access mode, canonical graph and execution-pin
consistency. This admission must leave all user bytes, canonical state, cursor
and generation counters unchanged. Invalid FD/access mode therefore remains
ahead of iovec count and pointer access. A malformed internal graph or an
execution pin with an active writer retains the existing internal -EIO
contract, rather than being treated as a normal Linux file state.

The original owner then prepares a zero-count plan. The adapter constructs the
80-byte iovec request from that result and the saved syscall arguments. The
original planner imports the table, performs its separate range pass, verifies
logical cursor headroom and selects a reachable prefix. An empty result returns
without RAM work or publication.

For a positive prefix the owner prepares the exact selected count. The native
adapter gathers the planner's bytes into a private RAM request and calls the
unchanged RAM provider on private work. It copies the entire user snapshot into
a private preview, appends the RAM reply to the phase-one request and invokes
the original iovec verifier. Imported vectors remain stable even when read
destinations overlap each other or the original table.

Finally, the original canonical owner validates the complete transaction and
publishes its state once. Only a matching successful count allows the adapter
to copy the preview into the actual user snapshot. A failed import, invalid
stage or rejected RAM payload leaves the actual user page and canonical graph
unchanged. A positive prefix followed by a later inaccessible byte returns and
publishes the prefix. Finite RAM capacity remains a profile limit.

Shape refusals return -EIO before touching any root. Other syscall numbers
return -ENOSYS without changing any root. Scratch after offset4192 can change
during handled calls; the request, pre-existing reply and execution-pin bytes
are always preserved.

## Object and source identity

The [builder](../tools/build_hia_vfs_iovec.py) exposes source_paths() and
build_objects(disjoint_compiler, views_compiler, core_compiler, output, ...).
It returns an ordered list of four objects and their exact SHA-256 values:

1. The new native composition.
2. The original open_owner provider.
3. The original iovec_io provider.
4. The original ram_file provider.

The common bundle already contains vfs_exec_io_syscalls, which satisfies the
remaining import. Standalone qualification adds that unchanged provider as a
fifth object. Only profile/export declarations change on production providers;
their entire original function bodies are retained and hashed separately.

Every object is compiled twice with an empty PATH. The prelink gate and linker
consume identical sealed object bytes. Complete linked and loaded text is
bound with only declared relocations. The standalone five-object bundle fits
the original gate; the common bundle uses the separately qualified 24-object
gate.

## Qualified standalone result

The final campaign compiled the exact c0d62d2f adapter with the independently
qualified disjoint compiler f890e615 and completed successfully. It compared
all 224 request bytes, 33264 arena bytes and 9024 state bytes for 548 calls:
95 directed cases, 350 deterministic randomized cases, 36 execution-pin cases
and 67 malformed input/graph cases. All 11 protected-memory probes, 82 actual
Linux comparisons, eight separately compiled wrong-implementation controls
and three staged-byte corruption controls also passed.

The actual Linux reference was the recorded x86-64 host kernel 6.18.64. This
campaign does not claim a pinned Linux boot or any guest execution. The native
adapter, all three unchanged provider bodies, the sequential admission body,
the compiler profiles and every transitive qualification input were bound by
60 source hashes and reread unchanged.

The complete [qualification archive and summary](../validation/native-vfs-iovec-composition-20261209/README.md)
retain 1340 original files, including raw before/after calls, generated objects,
loaded-code receipts, all controls, the Linux oracle's binary transport and
the three native compiler executables. Every archive member was read back and
rehashed. The archive SHA-256 is
e17322618659427f6cc9c706237f8c8815c953dd88aae32bdfde61d7f35a81ec.

The earlier source-only checkpoint and its pending qualification status remain
in Git history. The fresh archived campaign supplies the qualification for the
exact restored source. Actual common-router host and PC/Q35 guest acceptance
are separate integration evidence.

## Qualification and reproduction

The [standalone driver](../tests/test_x86_vfs_iovec_syscalls.py) checks a full
byte-level host composition of separately Core-compiled original providers.
It compares every request, user, reply, scratch and state byte against the new
native function. A separate object-graph and iovec model checks the visible
result, complete file state and user page.

Protected-process probes use actual inaccessible pages, read-only requests,
read-only writev source pages, inaccessible user pages for pointer-avoiding
refusals, and inaccessible complete roots for early shape/number checks.
Each probe runs in a bounded child process and compares all accessible bytes
and canaries.

For Linux comparison, a small host-only
[C transport](../tests/linux_reference/native_iovec_oracle.c) is compiled as a
PIE executable. It safely reserves a fresh 0x600000 user page with inaccessible
neighbors using MAP_FIXED_NOREPLACE. Thus Linux and HIA receive byte-identical
pages, including table/data aliases and the same numerical vector addresses.
Only the valid logical FD number is translated to a private host descriptor.
The comparator checks return value, shared cursor, complete file bytes and the
whole user page. Its source, compiler, executable and raw binary input/output
are retained. This is execution of the recorded host kernel, not a claim to
have booted the pinned Linux baseline.

Native source controls cover admission, operation/count decoding, selected
prefix, gathering, private verification, canonical publication and user
publication. Separate private-byte damage probes corrupt plan padding, RAM
reply data and staged RAM work and require refusal before canonical or user
publication.

Run after independently qualifying the disjoint compiler:

    make -f Makefile -f tools/vfs_native_iovec.mk test-native-vfs-iovec \
      HEPTA_COMPILER=/absolute/path/to/native-compiler \
      HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/link-views-compiler \
      HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/link-disjoint-compiler \
      NATIVE_VFS_IOVEC_OUTPUT=/absolute/path/to/new-output

The standalone command does not claim any guest execution. Actual common-router
guest adoption has its own frozen inputs and raw observations.

General process-owned tables, concurrent publication, faultable CPL0 copying,
arbitrary user mappings, other file types, preadv/pwritev and their v2 variants
remain open. This increment does not change those boundaries.

