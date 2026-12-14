# Ordinary NONBLOCK owner: independent host campaign

This campaign qualifies the new two-entry ordinary owner against complete
storage observations, the existing ordinary VFS router, and a fresh Linux host
reference. The source and builder are specified in
[the component contract](native-disk-init-nonblock.md). This document describes
the test inventory and the observed successful run recorded below. That result
belongs to its exact tested source revision and does not qualify later runtime
integration.

The host does not execute the privileged frame bridge, a privileged exec
provider, a HeptaKernel guest, or a pinned Linux guest. It does not change an
original provider, compiler lock, ordinary admission gate, or stack policy.

## Component and original-object custody

The component report is revalidated before loading code. Both exported entry
points must come from the same complete object:

| Entry | Native parameters | Result |
| --- | --- | --- |
| `native_disk_init_nonblock_begin` | mutable raw frame of 160 bytes; mutable context of 122,880 bytes | full `u64` |
| `native_disk_init_nonblock_end` | the same two roots; bridge status `u32` | full `u64` |

The host builds the original production dispatcher with its unchanged 23
objects, 53 ABI records, and 36 external relocations. It appends the new
two-export, zero-import object and submits that exact inventory to the existing
24-object native gate: **24 objects, 55 records, 36 relocations, capacity 24**.
Both admission and linking consume the sealed same bytes. The final metadata
section must be the complete ordered concatenation of the 24 input sections.

The whole caller text, both export wrappers, all original object bytes, all
resolved text bindings, and the complete loaded shared-library text are checked.
The 23-object inventory does not imply that every one of its exports executed.
The report counts actual calls to the original top-level router separately
from calls to the new owner.

The fresh Linux collector is the unchanged
`tests/linux_reference/ofd_nonblock_init.c`, compiled only after the native
inventory has been bound. Its input contains requests and no expected answers.
Its complete raw stdout, stderr, source copy, compiler invocation, executable
identity, and decoded observations are retained. The program uses its normal
host path and ordinary Linux syscalls; no privileged terminal is invoked.

## Independent state oracle

The owner oracle is written directly in Python from the public transaction
contract. It reads the full old storage and predicts the complete new storage,
including unchanged bytes. It does not call HIA helpers or derive expected
values from emitted instructions.

Admission requires exact root lengths. `begin` additionally requires eight
persistent words, each either zero or `O_NONBLOCK`, and an entirely idle
96-byte transaction area. `end` validates the active marker, field ranges,
reserved words, the projected argument offset, and unused-field constraints.
Protocol refusal preserves both complete roots.

The independent model treats the bridge's `u32` result and the syscall's
full-width `u64` result as different values. A nonzero bridge result cannot
publish an open or `F_SETFL` bit. A Linux errno also cannot publish one, even
when the bridge result is zero. All normal ends reconcile live/free/new OFD
rows and clear all 96 transaction bytes. They restore the complete original
argument in the raw frame. A zero bridge result also restores the corresponding
saved and packet fields; an owned open additionally restores its private
request field. Nonzero bridge results preserve uncaptured private snapshots.

A successful `F_GETFL` must first match the original canonical access,
`O_APPEND`, and `O_LARGEFILE` result. The owner may then merge the shared
`O_NONBLOCK` bit into all three specified result locations. An integrity
refusal still restores the argument, reconciles lifetime, and clears the
transaction, while refusing a new flag publication.

The lifetime model preserves bits only for rows live both before and after the
bracketed operation. It includes every one of the eight OFD positions and
deliberately uses descriptor numbers different from their OFD row numbers.
The current immutable provider set excludes freeing and reallocating the same
live row within one bracketed interval. The host does not establish this rule
for future providers or concurrent descriptor mutation.

## Frame transport and native router execution

The fixture copies the original raw-frame fields to the existing 128-byte
saved layout and 224-byte packet layout, calls the actual ordinary dispatcher,
and copies its result back to the specified fields. These copies are explicit
Python fixture transport. Their complete before/after bytes are saved and
replayed. They are not execution evidence for the privileged syscall capture
or frame bridge.

The ordinary router receives its three original, disjoint views: packet 224,
arena 4,192, and canonical state 9,024 bytes. Every router return, complete
packet, complete arena, complete canonical state, remaining context byte, raw
frame byte, and outer guard is compared with the existing independent object
graph model.

The 9,024-byte router state includes the original 32-byte executable-pin
extension after the 8,992-byte descriptor/OFD/inode graph. Fixtures use the
existing `original.state_of(model)` helper to retain its required magic,
nonzero epoch, and empty active-inode/version fields. An empty active pin is
not an all-zero extension: the unchanged `open` provider rejects that malformed
header with `-5`. State updates preserve the complete extension, and the
released-OFD source-control fixture also starts from this valid original
format. This corrects fixture admission without changing an original provider,
the NONBLOCK owner, the independent return/storage oracle, or campaign counts.

## Fresh Linux comparison

All 604 existing reference fixtures are generated afresh. Their exact request
stream is 58,024 bytes with SHA256
`27f1d099cf2ce121360bee84645f434d99474a467be0bbb8b19451d5d516ab00`.
The test regenerates and checks this stream rather than reading expected output
from a saved acceptance receipt.

Each fixture opens two independent OFDs for one inode, duplicates the target
OFD, assigns independent close-on-exec bits, positions the shared and control
cursors, optionally closes the target, executes `F_SETFL`, and executes one
`read`, `write`, `pread64`, or `pwrite64`. Queries before, between, and after
these actions check both aliases, independent descriptor flags, the shared
cursor, and the independent control cursor.

The comparison covers initial and updated combinations of `O_APPEND` and
`O_NONBLOCK`, access modes, ignored flag bits, high register words, invalid and
closed descriptors, end-of-file and short reads, and positional append writes.
It compares the complete 256-byte user observation and the complete final file.

Linux's complete three `stat` records and filesystem-magic observation remain
in the reference evidence and are checked by its independent decoder. The HIA
campaign reads size from complete canonical inode bytes; it does not claim to
have executed HIA `fstat` or filesystem-magic operations.

Additional actual-router histories exercise shared `dup`, `F_DUPFD_CLOEXEC`,
`dup2`, `dup3`, close-range close-on-exec, close-range release, final close, and
reopen. They also cover a maximum OFD generation: a NONBLOCK-only change leaves
the original canonical state unchanged, while a failing append or close
operation preserves the existing NONBLOCK bit.

## Controlled normal-return observations

Independent owned-buffer middle fixtures cover all six selected `u32` bridge
statuses, full-width syscall results including `2^32`, `2^63`, and all-one bits,
all relevant restore paths, both owned-address windows and their boundaries,
all eight liveness positions, dirty provider effects, and repeated `end`.
Successful exec fixtures replace the entire raw frame before `end` and verify
that the replacement survives. These fixtures execute the new owner only;
they are not successful exec-provider or guest evidence.

Wrong-size, busy, invalid persistent-word, invalid transaction, and integrity
cases use accessible, individually allocated roots with correct actual backing
sizes. There are no protected-memory experiments or intentional faults.

Twenty-seven separately compiled source controls target exact shape checks,
busy admission, persistent-word validation, projection masks, low-word syscall
arguments, the last OFD, descriptor-to-object lookup, owned-path classification,
all restore variants, shared publication, lifetime reconciliation, bridge and
errno admission, full-width status transport, and transaction clearing. Each
control keeps its static control-flow structure and returns normally on a
bounded witness. The original component is checked on that same witness.
A compiler refusal, trap, timeout, guard corruption, or indistinguishable
result fails the campaign instead of counting as a detected control.
No executable byte mutation is used.

## Inventory and complete readback

The following inventory was observed in the successful run documented below.
Its owner total includes the 27 separately compiled source-control entries:

| Category | New owner entry calls | Original top-level router calls |
| --- | ---: | ---: |
| 604 Linux-matched fixtures | 32,744 | 16,372 |
| Additional real lifecycle and overflow histories | 48 | 24 |
| 1,750 controlled middle fixtures, including four repeated ends | 3,504 | 0 |
| Shape, protocol, and integrity cases | 136 | 0 |
| Original witnesses for compiled controls | 27 | 0 |
| Separately compiled normal-return controls | 27 | 0 |
| **Total** | **36,486** | **16,396** |

The independent Linux host collector has 1,208 explicitly tested syscalls:
one setter and one I/O operation per fixture. Its setup and observation syscalls
are outside that count. There are zero privileged bridge/provider calls and
zero guest executions in this host campaign.

Every exact-shape owner call observes 123,040 payload bytes and 256 outer guard
bytes. Complete guarded allocations are deduplicated by SHA256 and stored in
a compressed pack with an exact index. The ordered trace contains 87,424
records: owner calls, actual router calls, explicit layout copies, and
controlled fixture changes. The replayer reads every referenced complete blob,
rechecks every guard, recomputes every native-call oracle, and checks every
compiled-control discrepancy without making another native call. It also
re-decodes the fresh Linux stdout and rechecks every fixture comparison.

All source inputs, tool binaries, component reports, original object bytes,
control objects, linked images, and loaded text are read back. Source, object,
and input snapshots remain in the output directory even if the campaign fails.
Counts become observed evidence only after these checks complete.


## Observed result, 2026-12-14

The [successful job 151603270300](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49275154394/job/151603270300)
ran from `2026-12-14T12:03:46Z` to `2026-12-14T12:07:16Z` for commit
`506516d3af60f22a36f3b9a797a5c1bb312c3b2c`. Compiler reproduction, native
admission, the complete host campaign, the final receipt checks, and artifact
upload all completed successfully.

The final receipt reports 36,459 original owner entries and 27 compiled
source-control entries, 16,396 original router calls, 604 fresh Linux fixtures,
and 1,208 explicitly tested Linux calls. It records 1,750 controlled middle
fixtures, 186 source inputs, and 123,296 complete guarded owner bytes per
exact-shape call.

The independent reread passed over 87,424 saved records: 36,486 owner,
16,396 router, 32,792 layout, and 1,750 fixture records. It reread 85,789 guarded
root blobs and checked all 27 controls. Its new-native-call, new-Linux-execution,
and new-guest-execution counters were zero; saved records and replay are not
additional executions.

The ordinary combined graph contains 24 objects, 55 ABI records, and 36
relocations, with all 23 original objects preserved and the unchanged
capacity-24 gate. The standalone stack requirement was 23,680 bytes under
the unchanged `3 * 6528 + 4096` policy and fixed 65,536-byte limit.
Callback and full-runtime stack proofs are still required.

[Complete retained evidence](../validation/nonblock-host-20261214/README.md)
includes the original 159,697-byte job log, its SHA256, the exact printed CI
receipt, API run/job metadata, and the identity of artifact
`16749880388` (114,199,275 bytes). The ZIP digest is the matching API/upload-log
value; this evidence collection did not independently download and hash it.

This is ordinary host qualification. Privileged calls and guest executions
remain zero, `callback_stack_qualified=false`,
`runtime_qualified=false`, and `full_linux_acceptance="HOLD"`.

## Invocation and limits

After building the ordinary component and the released compiler chain:

~~~sh
python tests/test_disk_init_nonblock.py \
  --native-report build/disk-init-nonblock-component/report.json \
  --views-compiler-dir build/link-views-compiler \
  --subviews-compiler-dir build/link-subviews-compiler \
  --output build/disk-init-nonblock-host
~~~

The core and disjoint compiler paths default to the validated component report;
explicit matching `--core-compiler` and `--disjoint-compiler-dir` arguments are
also accepted.

This work is limited to regular resident files and the pinned ordinary provider
set. It does not implement asynchronous I/O, readiness, sockets, pipes,
terminals, general devices, `FIONBIO`, or scheduling. It does not qualify SMP,
unbracketed mutation, a new in-call allocation lifecycle, privileged exec, or
actual syscall entry/return. Runtime adoption still requires physical root
binding, the unchanged callback stack policy, and guest evidence. Full Linux
acceptance remains **HOLD**.
