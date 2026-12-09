# Open-description queries after actual file exec

The default native HIA VFS router now has actual PC/Q35 guest qualification
for `fcntl(F_DUPFD_QUERY)`. The same static ELF executes successfully on
Linux. The query provider and default router are unchanged from their
[standalone](native-vfs-dupfd-query.md) and
[unified host](native-linux-vfs-dupfd-query.md) qualifications. This increment
closes their bounded actual-exec integration gap; full Linux acceptance
remains **HOLD**.

## Executed path

The original native SYSCALL entry captures all 160 raw bytes. The common
entry preserves that capture while building saved128 with the signed low32
syscall number. A genuine native HIA packet builder and page staging helpers
then supply the default router's three disjoint roots of exactly
224 / 4,192 / 9,024 bytes. The query branch uses checked subviews for the
128-byte request, private 96-byte reply and 8,992-byte canonical graph.
The executable pin remains outside the query provider's view.

The production linked composition contains 14 objects, 26 ABI records and
11 call relocations, including packet and staging exports. Native prelink
admission and linking consume the same sealed object bytes. Every linked
provider body and relocated text byte is checked. Both the privileged
capture profile and ordinary borrowed-view profiles retain their separate
compiler locks.

Every query is made by the new CPL3 program after a real file-backed exec
publication. The guest observes the complete request, user page, private
reply, canonical graph, executable pin and surrounding canaries before and
after routing. All 9,024 state bytes and all 4,096 user bytes remain unchanged
across each query. The full 64-bit result is independently checked by the
ELF's own instruction stream before its preserved-register checks.

## Query cases

Each normal guest executes fourteen query calls within a 73-syscall mixed
workload. The query cases cover:

- A live descriptor compared with itself, including a read-only descriptor.
- Two independent descriptions of the same inode, which return zero.
- Descriptions of different inodes, which return zero.
- A missing primary, missing secondary and two missing descriptors, each
  returning `-EBADF`.
- Nonzero high bits independently in the primary FD, command and secondary
  FD; actual full-width argument registers are captured and preserved, while
  the provider interprets their low32 values.
- An independently opened descriptor after exec, followed by a real dup
  alias. Distinct descriptor numbers sharing one description return one.
- The former alias after close, which returns `-EBADF`; no stale description
  identity is exposed.

The original model evolves the complete descriptor/OFD/inode graph through
the surrounding opens, dup, close, exec, sequential and positional I/O.
Expected identities are computed from those object references before any
guest output is read. A separate byte decoder cross-checks every query's
FD/OFD relationship, shared inode and complete state immutability. The
queries preserve the original mixed workload's final state and file bytes.

## Observed qualification

The final r2 campaign has these results:

| Observation | Count |
| --- | ---: |
| Normal guest runs, PC and Q35 | 2 |
| Normal native raw captures | 146 |
| Normal native selected returns | 144 |
| Normal unified VFS routes | 132 |
| Normal post-exec identity queries | 28 |
| Normally returning incorrect-provider guest runs detected | 2 |
| Total final guest runs / actual exec publications | 4 / 4 |
| Actual Linux prefix calls before entering the same ELF | 37 |
| Query comparisons executed inside the same ELF on Linux | 14 |

The compiled incorrect provider compares inode numbers instead of open-file
description references. It is separately exported and linked beside the
unchanged production provider. Only the post-exec router selects it. Its
self-query first returns correctly, then its independent-same-inode query
returns one instead of zero. On both boards, all four native transport calls
return normally and the actual selected user frame contains that wrong one.
The user ELF branches to its precise UD2 mismatch site. The observer requires
that exact CPL3 exception and register frame, the one differing reply byte,
and unchanged complete state and user page. A timeout or arbitrary fault
cannot satisfy this control.

The Linux reference is the executing host kernel **6.18.64**, not a boot of
the pinned Linux source baseline. Linux executes the identical 3,443-byte
ELF, whose SHA-256 is
`4ae3f63599b9e646f2f98821b363601f6b18132e7907715ade208ce621ff4c7e`.
Its query result checks and preserved-register checks all pass; it exits
zero, leaves the executable file unchanged and produces the exact independently
expected final data file. This is separate from the native QEMU observations.

The first r1 campaign passed both positive guests and the Linux ELF but then
failed before building the control: the new harness passed decoded text to
the existing mutation helper, which requires bytes. R2 fixes only that
harness call. Native production source, production objects and user ELF are
identical across both attempts. The original r1 report remains **FAIL** and
its repeated positive results add no new qualification credit.

Complete attempts, raw streams, sources, derived fixtures, model bytes and
native objects are retained in
[the evidence directory](../validation/native-vfs-dupfd-query-guest-20261209/README.md).
The directory suffix is the UTC date; this session occurred on December 8
in America/New_York. Packaging and archive readback add no target executions.

## Reproduce and limits

```sh
make test-guest-native-vfs-dupfd-query \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/syscall-capture-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  QEMU=/path/to/qemu-system-x86_64 \
  NATIVE_VFS_DUPFD_QUERY_GUEST_OUTPUT=/path/to/fresh-output
```

If QEMU is invoked through a launcher, supply its actual executable through
`QEMU_BINARY=/path/to/actual/qemu-system-x86_64` as well. The test copies a
private workspace before deriving its workload and verifies live inputs
unchanged afterwards. Existing guest profiles remain intact.

The qualification retains one CPU, eight descriptors, eight descriptions,
two RAM inodes, a resident user page and exclusive state ownership. It does
not supply concurrent descriptor lifetimes, process-owned tables, O_PATH,
general faultable user copying, persistent storage, or complete Linux fcntl
semantics. Local qualification also does not establish a remote CI result.
