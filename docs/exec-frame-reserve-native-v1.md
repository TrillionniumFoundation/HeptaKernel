# Six-frame reserve: native private-buffer qualification v1

## Result and scope

The existing six-frame reservation HIA and its original PMM provider have now
executed as real x86-64 machine code over private host-owned memory. The fixed
two-object library passed **49 of 49 top-level native calls**, including **18
invalid-extent calls with every payload page set to PROT_NONE**. All 49 returns
and all three complete post-state buffers match the frozen final source corpus.
An independent bitmap-set and receipt specification also checks the semantic
postconditions described below.

The result is **NATIVE_PRIVATE_BUFFER_PASS**. It closes the ordinary host-buffer
execution gap of these three entries. It does not qualify live allocator
ownership, physical frame contents, a boot image, a shadow page table, terminal
publication, or exec completion. No guest, live PMM, physical-frame access,
compiler, or decoder was run by this new native campaign.

The new consumer is
[tests/test_disk_init_exec_frame_reserve_native_v1.py](../tests/test_disk_init_exec_frame_reserve_native_v1.py).
Its source is 30,962 bytes, SHA256
425493de222a2ab46078cda31d979750b591f63f57a4785f77b6e59e313ca995.
The HIA, its ABI, the static builder and checker, and both original evidence
capsules remain unchanged.

## Exactly which program ran

The input is the complete static evidence at repository revision
6139caa06bf8bb7b54d0343b80fe79d606d12d26. The existing static capsule's unchanged
restorer read back all **4,045 regular files / 98,760,728 bytes**, including file
modes. Its successful build is attempt-05/build.

| Input | Bytes | SHA256 |
| --- | ---: | --- |
| Original owner HIA | 65,227 | d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80 |
| Original PMM HIA | 64,581 | d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c |
| Owner object | 49,320 | d97ac0232f43fc4f4604d4718bfa20adf93464fe64e38bd8c8c0d70d4d147704 |
| PMM object | 27,688 | e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7 |
| Linked library | 84,672 | 3a3ffe5ffd2788dc84e5080c2a7fe75380ca66ab0e6e218eb1f407bb8291a1b4 |
| Complete linked .text | 73,634 | a38b891584dd7a94f487a61aa8b314f92b9a06d7e6dd202d731d1219ed2ef829 |
| Original complete build report | 202,883 | 39c23ba8c49e4e13119566a166b7d14e9e60cae9d06b339b76f69caa97c29b8e |

The earlier build already performed four real compiler launches: two identical
owner compilations and two identical provider compilations. This consumer
reuses their actual objects and complete streams. It reconstructs the exact
compiler stdin, checks the recorded empty-PATH invocations and five compiler
identities, verifies all 274 frozen sources and 290 artifacts, and binds both
whole object text intervals to the actual library. The sole external rel32 call
and all five ordinary ABI records are checked again. The original PMM adaptation
changes only its program header and public export spelling; its function body
is preserved.

The pinned original static checker is 32,247 bytes / SHA256
292b893194b5f2070d58003374398c2ae14bf6f9153f57c23f8589a2f88deda8.
The new consumer uses its complete original inventory and compile-input
functions and its exact reader/binder definitions. It does not invoke the
static prove() entry, install or modify the decoder-only guard, or rewrite
the original static reports. This is a separate program with an explicit native
execution scope.

Before the first call, the complete library is copied into an immutable memfd
with seal mask 15 and read back byte for byte. All four exported addresses,
including the provider, must have one consistent ELF load bias. The complete
loaded .text is compared with the ELF before and after the calls; the sealed
file and all original source/build inputs are read back afterward.

## Entry ABI and memory transport

Each entry uses six SysV AMD64 machine words: three pointer/length pairs. Its
return is the full unsigned 64-bit representation of zero or a negative errno.

| Entry | Pool | Official PMM metadata | Lease workspace |
| --- | --- | --- | --- |
| native_disk_init_exec_frame_reserve_v1 | read-only, 12,288 bytes | mutable, 4,096 bytes | mutable, 20,480 bytes |
| native_disk_init_exec_frame_abort_v1 | read-only, 12,288 bytes | mutable, 4,096 bytes | mutable, 20,480 bytes |
| native_disk_init_exec_frame_handoff_v1 | read-only, 12,288 bytes | read-only, 4,096 bytes | mutable, 20,480 bytes |

The test transports these pairs through ctypes. It obtains the unchanged
GuardedView definition from the pinned borrowed-view support source. Every
call receives three separately allocated, disjoint mappings with complete
canaries and inaccessible outer guard pages. Each logical view ends exactly at
an inaccessible page. Read-only roots are actually mapped read-only, including
the official metadata during handoff.

For each of the 18 wrong-length calls, all three accessible payload mappings
are changed to PROT_NONE immediately before the native call. The original entry
returns -EINVAL without faulting. Permissions are then restored so all bytes
and canaries can be compared. These are actual no-payload-access experiments,
not interpreter read counters.

Physical addresses in the fixtures are integer values inside metadata and
receipts. The consumer never maps or dereferences them.

## Fixed corpus selection

The source capsule's unchanged restorer verified **1,100 regular files /
62,267,517 bytes**. The final corrected corpus is
final-source-data/data/report.json, 14,571,052 bytes / SHA256
1dc839c1efbcd7d281f92151bee386c9e86e2042348914af10340d6370079cc7.
Its HIA identity is the owner SHA above. The earlier withdrawn-source run is
retained in the capsule and is not selected.

The selection rule is fixed before loading machine code: execute every final
corpus call whose subject_sha256 is the original owner and whose fault is
null. It does not inspect native results when selecting cases.

| Corpus category | Calls | Native credit |
| --- | ---: | --- |
| Original HIA, no provider injection | 49 | All executed |
| Interpreter-only provider fault injection | 16 | None |
| Altered HIA source controls | 3 | None |
| Total final source corpus | 68 | 49 |

All 68 trace files are checked against the complete final report and the pinned
capsule manifest. Every selected before/after root file is hash-checked before
use. The 49 real calls break down as 18 reserve, 23 abort, and 8 handoff calls.

| Native semantic outcome | Calls | Independent postcondition |
| --- | ---: | --- |
| Successful reserve | 9 | Six first-fit frames, exact bitmap/free counts, full receipt and both snapshots |
| Successful abort | 6 | Exact original official metadata restored, complete 256-byte receipt cleared |
| Successful handoff | 1 | Official metadata unchanged; authoritative receipt phase changes from 1 to 2 |
| Wrong view extent | 18 | -EINVAL, no payload access, all complete buffers unchanged |
| Other refusal | 15 | Official metadata unchanged; required receipt and snapshot authority preserved |

The successful allocation fixtures cover preoccupied pages, six fragmented
one-page arenas, the upper end of the accepted physical interval, and multiple
arenas with preserved nonzero metadata tail bytes. Refusal cases include
insufficient capacity, changed live geometry, stale official metadata,
corrupted lease fields or snapshots, and attempts to reuse a phase-2 lease.

## Independent semantic checks and limits

A small set-based allocator specification parses the actual metadata geometry,
enumerates occupied bitmap positions, chooses the first six free pages in arena
order, and updates only those bits and the affected free counts. It constructs
the entire canonical 256-byte receipt independently, including six distinct
physical values, six arena indices, before/after counts, stage and reserved
fields. It also checks the authoritative BEFORE and AFTER snapshots at workspace
offsets 12,288 and 16,384.

Successful abort and handoff inputs must reproduce the same independent
allocation result from their BEFORE snapshot. Abort must restore the full
original metadata and clear the receipt. Handoff must preserve the metadata and
change only the authoritative phase. Scratch bytes are additionally compared
against the complete frozen source post-state.

The source/native whole-buffer comparison remains a differential check; it is
not described as an independent semantic proof. The independent model
supplements that comparison for allocation and lease postconditions. Neither
post-state observation can establish the temporal ordering of individual
writes. The original source publication-order checks remain source-only.

The test observes 49 top-level native entry returns. It does not instrument
internal PMM calls or count the source interpreter's 278 provider calls as
native executions. The report field
native_image.provider_export_invocations counts direct host dispatch to the
provider export; it is zero because the host dispatches only the three lease
entries. Internal provider invocation count is explicitly unknown.

Each test fixture is private, exclusive host memory. Copying a phase-1 receipt
does not establish live ownership. The existing ABI still requires the sole
lease owner, a quiescent allocator, correct lifetimes and alias retirement.
There is no concurrent allocator/DMA test and no claim of atomic publication.
Phase 2 still requires a separate terminal owner and settlement contract.

## Recorded run

The actual campaign ran on ai395 under a 120-second external subprocess
timeout. Durable job 1a2cbed8770-13a23-419f terminated successfully with exit 0.
The native subprocess returned 0, produced a 303-byte stdout summary and an
empty stderr, and completed in approximately 0.717 seconds. This elapsed time
is an execution receipt, not a performance claim.

The report at native-r1/report.json is 393,913 bytes / SHA256
76cfb4ade023c39e6d4a99b2f8b0c92a85338b8592e8fe4bfac84fd2955d6980.
Attempted, returned and passed top-level calls are all 49; the count is known.
The successful native run performed no compiler or decoder launch.

Before that run, consumer-preflight-r1 checked the complete input binding and
model consistency as data only. Separate actual -O and -OO invocations
refused before creating their requested output directories. Those preflight
operations receive zero native subject credit.

The consumer writes a pending record immediately before a native invocation and
a returned count immediately after observing its return. A process crash or
timeout with a pending invocation must not be converted into a claimed exact
completed-call count.

## Reproduce

Use Linux x86-64 and a fresh work directory outside the repository. The original
capsules are restored once; the native target does not rebuild them.

~~~sh
frame_work="$(mktemp -d)"
python3 -I -S -B \
  validation/exec-frame-reserve-static-proof-v1-20261231/restore.py \
  --output "$frame_work/static"
python3 -I -S -B \
  tools/restore_disk_init_exec_frame_reserve_source_evidence_v1.py \
  --archive validation/exec-frame-reserve-cfg-fix-v1-20261231/evidence.tar.xz \
  --manifest validation/exec-frame-reserve-cfg-fix-v1-20261231/manifest.json \
  --output "$frame_work/source"
make -f tools/disk_init_exec_frame_reserve_native_v1.mk \
  native-disk-init-exec-frame-reserve-v1 \
  HIA_EXEC_FRAME_NATIVE_STATIC_BUILD="$frame_work/static/attempt-05/build" \
  HIA_EXEC_FRAME_NATIVE_SOURCE_EVIDENCE="$frame_work/source" \
  HIA_EXEC_FRAME_NATIVE_OUTPUT="$frame_work/native"
~~~

The direct Python entry additionally accepts --source-manifest and
--static-checker; both must match their fixed identities. The output directory
must be new and outside the source and evidence trees. Optimized Python
execution is rejected because the unchanged original readers and guarded
transport use assertions.

The complete new evidence is under
[validation/exec-frame-reserve-native-v1-20261231](../validation/exec-frame-reserve-native-v1-20261231/).
It retains the original packed capsules, unchanged restorers, full restoration
streams, frozen new consumer, preflight and optimized-rejection streams, actual
launch argv and streams, pending/returned records, and every actual post-state.
The archive index records every retained regular file and mode. The restored
duplicate source/static trees can be recreated byte for byte from the included
original capsules; their prior failures and refusal evidence remain inside
those capsules.

## Remaining integration work

This result does not compose frame reserve with frame bind, path reserve, a
live-context freshness check, or the older exec publisher. It does not change
the boot caller or release a held prepared image. The existing fixed-bank
publisher has different physical geometry and ownership assumptions, so the
six fresh frame identities need an explicitly compatible terminal contract.
The independent caller117 full-image binding gate and live exec commit remain
outside this qualification.
