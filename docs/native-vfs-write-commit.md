# Native publication after a partial user copy

`src/x86_vfs_write_commit.hepta` publishes a trusted staged prefix after the
original write request has passed native admission. A short successful copy
publishes only its copied bytes and advances the shared file cursor by that
amount. A first-byte copy fault returns the full 64-bit `-EFAULT`; for a sparse
write it also publishes the zero-filled hole and inode size change performed
by the pinned Linux shmem implementation.

The host composition is qualified. The entry consumes a copied-count
assertion from its caller; it does not prove that copying happened or recover
a CPU fault itself. A separate recoverable-copy transport must establish that
assertion while retaining exclusive ownership of the same canonical state.
Full Linux acceptance remains **HOLD**.

## Three-root ABI

```text
native_vfs_write_commit(request: mutbuf, staged: mutbuf, state: mutbuf) -> u64
```

| Root | Exact length | Meaning |
| --- | ---: | --- |
| `request` | 136 bytes | Original saved128 registers followed by the actual copied-prefix count as a little-endian u64 at offset 128. |
| `staged` | 4096 bytes | Stable copied bytes beginning at offset zero. Only the accepted prefix must be readable. |
| `state` | 9024 bytes | Existing descriptor/OFD/inode graph followed by the execution-pin fields. |

The roots must be disjoint and stable. Positive publication requires writable
request and state roots. Refusal, zero-request and first-byte-fault paths do
not modify the request; the protected-memory campaign runs those requests
from physically read-only pages. State mutation on a first-byte fault is
limited to the shmem sparse-hole case described below.

The request retains its original syscall number, numeric source address and
requested count after every normally returning call. The copied-count suffix,
all staged bytes and the complete execution pin are preserved. Errors are
sign-extended into the full 64-bit public result.

## Original admission precedes copied-count handling

The entry first checks all three root lengths without loading their payloads.
It then calls the unchanged read-only `vfs_write_preflight` on the original
request and state. That admission retains low-32-bit number/FD interpretation,
descriptor and access checks, numeric user bounds, the 4096-byte count limit,
complete graph and execution-pin validation, active-writer exclusion,
original shared-cursor headroom, and capacity/generation checks.

This is a separate **general numeric-address transport**. It intentionally
does not apply the earlier direct transport's fixed logical user-window
check. The numeric address may describe a real source that crosses a page
boundary. Numeric admission does not establish page mapping, readability,
ownership or successful copying; the external copier must supply those
properties. Both earlier fixed-window transports and the retained sequential
owner remain unchanged.

Only a successful admission result in `[0, 4096]` permits the entry to read
the copied-count suffix. It then follows this order:

| Condition | Result and publication |
| --- | --- |
| Original admission refuses | Return that exact full-width error; do not read copied-count metadata or staged bytes. |
| Copied count exceeds admitted transfer | Return `-EIO`; all three roots remain unchanged. An encoded negative errno supplied as copied count is rejected by this bound. |
| Admitted transfer and copied count are both zero | Return zero; all roots remain unchanged. |
| Positive admission, zero copied bytes | Apply the scoped shmem sparse-hole rule, then return `-EFAULT`; do not read staged bytes. |
| Positive copied prefix within the admitted transfer | Publish exactly that prefix through the unchanged sequential owner. |

Admission is evaluated using the **original requested amount**, before a
short copied count can change any request field. A short copy therefore
cannot hide an original cursor overflow, generation exhaustion or other
earlier refusal.

For a positive prefix, the entry saves the original number, address and
count, temporarily sets them to `1`, `0x600000` and the copied count, and
passes an exact read-only saved128 subview plus staged/state roots to
`vfs_exec_io_syscalls`. It then restores all three original fields. The
temporary address gives staged offset zero the meaning expected by the
unchanged fixed-window owner; it does not replace the original address
admission. The owner's existing gap, byte, inode and OFD publication logic
performs the positive write.

The caller must retain exclusive, stable ownership across initial admission,
recoverable copying and this commit. Repeating admission does not establish
a concurrency transaction or preserve an earlier admission snapshot against
intervening changes. The staged prefix must remain readable throughout
publication. A hardware fault in that trusted prefix is outside this entry's
recovery contract.

## First-byte faults and pinned shmem behavior

The first host attempt exposed a concrete difference from the initial
design: Linux can change file size even when `write` returns `-EFAULT` before
copying its first byte. On a six-byte shmem file with the cursor at byte 17,
an inaccessible first source byte produces `-EFAULT`, leaves the cursor at
17, and extends the file to 17 bytes with a zero-filled hole.

The pinned Linux 7.3.4 source explains this result. In
[`mm/shmem.c`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/shmem.c),
`shmem_write_end` extends inode size to the write position plus copied count,
including a copied count of zero. In
[`mm/filemap.c`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/filemap.c),
`generic_perform_write` invokes that completion operation before reporting
the copy fault; it advances the shared position only after a positive total
written count.

The revised native zero-prefix path mirrors those observable RAM-file
semantics. It computes the effective position from append state and the
shared cursor. If that position exceeds the old size, it zeroes the gap,
extends size to the position, and increments the local inode change
generation once. It preserves the OFD cursor and generation. A non-sparse
fault and an append-at-EOF fault preserve all state. The local generation is
the existing profile's change counter, not a claim about a Linux internal
generation field.

Original positive admission has already established capacity and generation
headroom before this new publication can run. The copied-count bound also
precedes it, so overstated or encoded-errno metadata cannot publish a hole.
This behavior is bound specifically to shmem/RAM file bytes, size and cursor;
other Linux filesystems may implement different write completion semantics.

The [retained source reference](../validation/native-vfs-write-commit-20261208/linux-reference/)
contains both complete upstream source files, their Git blob identities,
the pinned commit lookup and complete root/mm tree responses. Qualification
reconstructs both Git tree objects and checks each source blob as an actual
member of the pinned mm tree. The original commit-addressed root-tree API
response is preserved separately; the explicitly tree-addressed response
and reconstructed object supply the checked root-tree identity.

## Native source and link custody

The build binds all 17 preflight helper bodies and the complete retained
sequential owner. The new commit source additionally carries nine byte-exact
owner helpers for word access, graph offsets and gap zeroing. Its only new
functions are the public composition and the bounded zero-copy sparse-hole
publication helper.

The preflight and owner compile under the locked borrowed-view profile; the
composition compiles under the locked checked-subview profile. Repeated
empty-PATH compilation must yield identical bytes. Native prelink admission
checks **three objects, five ABI records and two relocations**, then links
immutable sealed inputs. Every loaded native text byte and all frozen source
and tool inputs are rechecked after the campaign.

| Final production artifact | SHA-256 |
| --- | --- |
| Commit source | `9c84ab2f0c52f77ea2f549134115b6d914211d0f44f2cc72b22f78814338d6b3` |
| Commit object | `cf176033384c4f765d9afa847fcfd07a655c261b803d6420a21947f07f36225a` |
| Unchanged preflight object | `d703e6aa568d68ec84776aabdf3980980325ecbebba4f9674449f1193b10c723` |
| Unchanged owner object | `26a1f7d929c568be19607a632ec180cb25a9fb266aad3111b027f3f48cc753b0` |
| Linked shared object | `f6a203fd548a55d987dd9c589e0483c940c7dc1a2ff344019d37cea251cca6b1` |
| Complete loaded text | `d5010aff36ff873ab065572d8680f0599bc96bfbfa424d25bba8d4765a3b680e` |

## Final host qualification

`native-vfs-write-commit-host-r3` is **PASS**.

| Observation | Count |
| --- | ---: |
| Complete independent byte-graph transitions | 2898 |
| Above cases also compared with the separately compiled original Core owner | 808 |
| Protected-memory calls | 55 |
| Exact actual Linux memfd/shmem comparisons | 128 |
| Positive partial writes within those Linux comparisons | 16 |
| First-byte `-EFAULT` results within those Linux comparisons | 12 |
| Sparse zero-copy size extensions within those faults | 3 |
| Normally returning compiled incorrect controls detected | 11 |
| Deliberately eager staged-read control caught by exact SIGSEGV | 1 |
| Guest executions in this host campaign | 0 |

The independent model decodes and validates the byte graph, computes with
unbounded Python integers, and manually constructs expected prefix/hole
publication. Every directed case checks the full result, all three complete
roots and six canaries. Cases include arbitrary valid numeric source
addresses, malformed shapes/graphs, high register bits, nonidentity
descriptor/OFD/inode placement, execution pins, append, capacity, sparse
positions, original-request overflow, exhausted generations, zero counts,
overstated prefixes and encoded-errno metadata. Positive valid prefixes and
ordinary zero requests also match the separately compiled unchanged owner
after explicit request normalization.

The protected-memory worker checks nine inaccessible malformed shapes,
32 calls with entirely inaccessible staged payloads, two early errors with
both the copied-count suffix and state inaccessible, and 12 successful calls
whose logical 4096-byte staged view crosses into a `PROT_NONE` page. For
those successful calls only the claimed 1-, 8- or 16-byte prefix is readable,
and that readable page is physically read-only. Every backing byte is
checked after protections are restored.

The Linux comparisons run on host kernel **6.18.64**, using memfd files whose
filesystem magic is checked as shmem/tmpfs. Source pages are read-only and
inaccessible on opposite sides of a controlled boundary. Expected copied
counts derive from that page layout, independently of Linux's returned
value. Each case checks result, complete file bytes, size, shared cursor and
unchanged source backing. The receipt records the kernel identity,
filesystem identity, source pointer/payload hash, initial file, staged prefix
and both observed outcomes. Three exact assertions retain the sparse
first-byte-fault counterexample that invalidated the first design.

The 11 normally returning controls ignore original admission or address
admission, skip copied-count bounds, return zero or a narrow errno for a
fault, omit sparse-fault hole publication, publish the original requested
count, retain the original numeric address for staging, or omit one of the
three request-field restorations. Each variant is separately compiled and
linked, then must return an incorrect complete observation.

A distinct eager-read control loads staged byte zero before copied-count
handling. An isolated worker records entry and then must terminate with
**SIGSEGV (-11)**. The production composition returns full-width `-EFAULT`
on that same inaccessible non-sparse input. This is a sensitivity check for
unnecessary accesses; it is not a native fault-recovery result.

## Preserved attempts and reproduction

The [complete evidence](../validation/native-vfs-write-commit-20261208/)
retains the initial compile-only build, the failed first host campaign and
both successful host campaigns. The failed campaign retains its original
failure and original no-hole source. Host r2 qualifies corrected publication;
host r3 adds complete reconstructed Git-tree membership binding. The r2 and
r3 production source, object and loaded-text identities are equal. Repeated
calls are not added together as extra coverage.

```sh
make test-vfs-write-commit \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  NATIVE_VFS_WRITE_COMMIT_OUTPUT=/path/to/fresh-output
```

This component provides bounded publication for a recovered prefix. It still
requires a separately qualified copier and integration across actual fault
return, retained admission and commit. It does not establish concurrent
descriptor lifetimes, general page-table ownership, SMAP behavior, arbitrary
filesystem write completion or full `write(2)` compatibility. Host, guest and
remote CI results remain separate claims.
