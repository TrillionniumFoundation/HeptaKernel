# Native unified VFS routing with a private staging arena

This page records the original r6 campaign. Its authoring receipts name local
router commit `752fcbe2` and guest commit `d466b624`; the independently repeated
public checkpoint is [3b1032a](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3b1032ae262ed984abc14fbad2422170d06740a5). Its eight-object base and ten-object guest
counts are historical. The later
[replacement guest](native-vfs-unified-replace.md) records the nine-object
base and actual post-exec dup2/dup3 calls separately.

This independent actual-guest profile composes the common Linux raw-frame
snapshot, the eight-object native unified VFS router, the existing native
open-packet constructor, and native user-page staging. It closes the
transport gap between the qualified host router and a real file-backed exec
workload. No existing owner body, compiler lock, or old profile changes.
Full Linux acceptance remains **HOLD**.

## Exact storage and native calls

The original incoming hardware capture occupies its own 160 bytes.
`native_linux_vfs_entry_snapshot` preserves that entire capture and produces
canonical saved128. Every actual syscall number carries a nonzero high
word: `0x13579bdf` before exec and `0x80000000` in the published ELF.
The guest therefore checks the common snapshot's number adaptation.
The unified router receives canonical input, so its own normalization is
idempotent here; independent high-word and negative-low32 router behavior
belongs to the separate host qualification.

The transport gives native HIA three real, disjoint mutable roots:

| Root | Exact length | Meaning |
| --- | ---: | --- |
| Kernel call | 224 | Saved128 followed by the unchanged namespace96 |
| Kernel arena | 4192 | Working user4096 followed by private reply96 |
| Canonical state | 9024 | FD/OFD/inode8992 followed by existing exec pin32 |

Four real native calls implement each routed operation:

1. `native_vfs_open_packet` copies the saved128 and namespace96 into call224.
2. `native_vfs_user_stage_in` copies the actual mapped user4096 into arena4192.
3. `native_linux_vfs_dispatch` borrows checked ranges and invokes its original
   strict I/O, open, scalar, or lifecycle owner.
4. `native_vfs_user_stage_out` copies only the arena's first4096 bytes back
   to the actual user4096.

The original user page always has the honest length **4096**. Its adjacent
page at `0x601000` is the published program's user stack. The profile does
not reclassify that page or pretend the user mapping contains a private
reply tail. Arena4192 is ordinary private kernel backing. The staging
helpers operate on this fixed, already mapped page; this does not qualify
copying from arbitrary faulting user addresses.

All supported VFS families go through the unified router:
`read`, `write`, `pread64`, `pwrite64`, `openat`, `lseek`, the existing
`fcntl` operations, `dup`, `close`, and `ftruncate`. The assembly transport checks only
the existing separately owned exec and exit paths before entering
the unified router for all other numbers. Legacy open/scalar/lifecycle/truncate
objects remain linked but unused on these routed calls; their removal is
not claimed.

## Full-width results after real exec

The published program first seeks FD2 to **4294967309**, requires the
complete RAX value in an actual CPL3 `CMPQ`, and then restores the cursor
to 2. It then executes the existing mixed I/O, append, descriptor, scalar,
and lifecycle workload. The native router's u64 result is saved with
`MOVQ` across stage-out and passed unchanged to the original return-frame
constructor. No result narrowing or `MOVSLQ` occurs on this path.

Every raw syscall, canonical saved frame, constructor request, selected160
return and original capture after the operation is compared byte for byte.
RCX/R11 remain bound to the selected RIP/flags. Negative errno results
retain all 64 bits. Final exit has an immediate saved128 guard record and
complete original-raw/full-state observations; it has no invented return.

The independent Python model applies both inserted `Model.operate(7, ...)`
calls in workload order before any guest output is inspected. Both seeks
increment the OFD generation even though the cursor is restored. Separate
binary receipts retain each complete 9024-byte before/after state and show
the exact generation and cursor changes. FD2 keeps the same OFD through the
later workload. The previous workload's final state plus exactly two OFD
generations is an additional cross-check, never the source of guest
expectations.

The normal **3511-byte ELF** executes unchanged on Linux, performs the same
full64 comparison, exits zero, and produces the expected file contents.
The original 3840-byte admission bound remains enforced. A shared
four-store helper preserves the exact argument scratch addresses, all
registers, flags and RSP while making room for the two extra calls.

## Complete immediate observations

The independent assembly observer only transports arguments and records
bytes. It does not construct syscall replies, select an errno, modify
canonical state, or inject an expected result.

| Stage record | Payload bytes | Before/after evidence |
| --- | ---: | --- |
| P: packet | 1008 | Saved128, namespace96 and guarded call240 |
| I: stage-in | 16880 | User4096, adjacent user-stack96 and guarded arena4208 |
| R: unified router | 27056 | Guarded call240, arena4208 and state9040 |
| O: stage-out | 16880 | User4096, adjacent user-stack96 and guarded arena4208 |

Each record starts with the actual counter, phase, ABI addresses and
lengths, full returned value, and existing active-exec pin. Sources,
destinations, canaries, private reply96 and all9024 state bytes are compared
immediately around every native call, including the last routed call.
The oracle carries the actual previous arena forward, proving that
stage-in preserves the private tail and stage-out leaves the next user page
unchanged. Expected state comes from the independent history; expected
read bytes come from independently modeled inode contents.

Each normal PC and Q35 guest completes:

| Observation | Count per board |
| --- | ---: |
| Actual high32 raw SYSCALL captures | 73 |
| Immediate common-snapshot guard records | 73 |
| Complete selected160 returns | 72 |
| Unified VFS routes | 66 |
| Native packet constructors | 66 |
| Native staging calls | 132 |
| Immediate P/I/R/O records | 264 |
| Successful real file-backed exec publications | 1 |
| Subsequent calls carrying the actual CPL3 entry witness | 35 |

## Controls and private-page hardware proof

Two independently compiled, normally returning controls are selected only
after the real exec publication. Both run on PC and Q35 with the same
normal ELF.

The router control masks the scalar result to 32 bits after the original
owner has updated the cursor and full64 private reply. At the first
post-exec lseek, canonical state and reply still contain 4294967309 but
the public return is 13. The observer requires exactly bit32 to differ,
then verifies the actual CPL3 expected-value comparison reaches its exact
UD2 site with the full specified register state.

The stage-out control copies only 2048 bytes and returns success normally.
The first post-exec pread requests offset1 and receives four bytes
`45 4c 46 02` in the kernel arena. State and router result4 are correct.
The actual user page retains zero at exactly offsets2048–2051. The real
ELF's content comparison reaches its specified UD2. The four-byte difference
is checked explicitly, along with every unchanged byte and guard.

A separate diagnostic ELF executes a CPL3 load from the actual private
reply address immediately after successful exec and its independent entry
snapshot. A discovery link obtains the real kernel symbol address, then a
same-size relink proves the address stayed fixed. On both boards the
hardware raises page fault **vector14, error5**: a user read of a present
supervisor page. The observer captures the actual six-qword hardware frame
at `ist_stack_top - 48`, CR2, the complete CPL3 entry witness176, the same
reply96 read by CPL0 after publication, and both arena guards.

The oracle requires exact CR2, faulting load RIP, CS, SS, RSP, saved flags
including fault-class RF, all fifteen pre-fault GPRs, and complete reply
contents. A generic fault or trace line cannot satisfy this diagnostic.
The normal stage records prove successful kernel use of the same backing;
the diagnostic adds the actual user-access refusal. This is a fixed
mapping isolation test, not an arbitrary user-copy recovery mechanism.

The campaign therefore contains eight actual guest executions: two normal,
four returning semantic controls, and two exact private-access refusals.

## Sealed object binding and reproduction

The production borrowed-view bundle contains ten objects, eighteen ABI
records and seven declared import relocations: the qualified eight-object
router bundle, open-packet constructor, and dual-export staging object.
The seven retained providers use the unchanged borrowed-view compiler; only the
unified router uses the separately locked checked-subview compiler.

Every compiler-output SHA is supplied to the immutable snapshot helper.
Native prelink, ABI observation and static linking consume the same fully
sealed memfd bytes. The 39 original native objects and one assembly boot
object, including the observer, are independently sealed in the same link.
Complete native text is checked after linking; only declared rel32 call
operands may change. Every original source, object and execution-tool
identity is reread. Controls retain their compilation hashes and use the
same admission/link process. Bundle counts are checked against the current
production builder receipt plus the two fixed helpers, so adding a retained
provider does not silently inherit an obsolete seven-object assumption.

Use public checkpoint `3b1032a` to reproduce the r6 object counts. Running the
same target on a later commit uses the current provider bundle and checks its
counts from that build's receipt; it retains this workload's separate scope.

```sh
make test-guest-native-vfs-unified-router \
  HEPTA_COMPILER=/path/to/locked/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/locked/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/locked/syscall \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/locked/views \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/qualified/subviews \
  QEMU=/path/to/qualified/qemu-system-x86_64 \
  QEMU_BINARY=/path/to/actual/qualified/qemu-system-x86_64 \
  NATIVE_VFS_UNIFIED_ROUTER_GUEST_OUTPUT=/tmp/unified-vfs-guest
```

The test derives only an isolated copy of the old fixtures; original raw
capture/file-exec refusal guards remain enforced. The initial seven-object composition is retained as historical r5 evidence;
the current r6 also routes the workload's one actual ftruncate through HIA.
No new fcntl duplication command is claimed by this unchanged workload.
Local evidence is under
`validation/native-vfs-unified-router-20261208/`. Local use of restored
Core/kernel/capture/views artifacts is described as lock verification.
The qualified subviews bootstrap receipt is separately bound. The workflow
reproduces the compiler chains when executed; a local pass is not a claim
that remote CI ran.

This remains a single-BSP bounded prototype with explicit assembly
transport, fixed mapped user storage and exclusive buffer ownership.
Scheduler/signals, per-task GS, nested interrupts, SMP, general user-copy
fault recovery, and the remaining Linux syscall obligations stay outside
this profile.
