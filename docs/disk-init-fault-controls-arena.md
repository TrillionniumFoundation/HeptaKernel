# Complete arena entry boundaries for fault-controls runtime102

The additive arena adapter exercises the original GS initialization and
syscall setup boundary corpus using the exact retained owners present in the
fault-controls runtime102 image. It preserves the original test file and its
complete case catalog, expected-result function, image binding and raw-record
oracle. The candidate report is verified with its actual verifier; the
original101 baseline is verified separately.

## Executed subjects and attribution

The original fixture has 49 argument-only cases. It exercises valid boundary
values, descriptor and stack alignment, stack overlap, arena limits, DMA and
context exclusion, the user window, IF, stale MSRs and incorrect descriptor
words. Both profiles execute on PC and Q35 using the locked QEMU binary.

| Profile | Provider objects | Fixture boots | Native calls |
| --- | --- | ---: | ---: |
| Arena | The complete retained GS and setup objects used in the actual runtime102 image | 2 | 98 |
| Legacy | Separate GS and setup control objects compiled from the exact legacy terminal literal profile | 2 | 98 |
| Total | Two standalone fixture images | 4 | 196 |

The legacy control objects require four actual HIA compiler processes: two
identical empty-PATH compilations for each of two providers. The arena objects
are read from the retained build; they are not recompiled. The adapter compares
complete object bytes, symbols and loaded text against both actual candidate
image forms before selection. Each fixture also runs the original complete
ELF64/ELF32 binding and direct-call target checks.

These are standalone privileged fixture boots. The campaign records zero
candidate-kernel-image boots and zero privileged host calls. The 98 legacy
control calls are kept separate from the 98 calls to candidate-retained arena
owners. Full runtime qualification and default promotion remain false;
whole-Linux acceptance remains HOLD.

## Immutable original observer

The source is `tests/test_disk_init_arena_entry.py`, exactly 15,372 bytes with
SHA-256 `921527922e0733c7904a78327f960337cdcf5665f87a3f6fb6a1a512ae3fead8`.
`tools/disk_init_fault_controls_arena_support.py` changes only admission,
the distinct report schema and candidate attribution, the retained object
selection, source-snapshot destinations and additional complete object
receipts. Every edit has a unique checked match and an exact inverse. Applying
all inverses must recover every byte of the original source.

The original `cases`, `expected` and `image_binding` function bodies and the
entire inline raw-record oracle remain byte-identical in the derived observer.
The replay oracle is mechanically extracted from that same complete inline
block, dedented into a callable function and retained alongside the complete
derived observer and edit contract. It checks all 49 records, every input
argument, status, six MSRs, six callee registers, the caller stack, IF, and all
104 subject/guard bytes per record. No original validator is replaced.

## Independent readback and observer controls

The producer immediately reads all four raw observation streams and repeats
the complete original oracle and image checks. A separate-process saved replay
performs those checks again without another boot or compilation. It also
revalidates the actual runtime102 image, retained baseline, selected native
objects, compiler qualification, exact command journals, source snapshots and
complete artifact inventory before and after readback.

For each of the four real raw streams, 127 saved-data mutations must fail the
unchanged original oracle: stream length/signature/count, each of five input
arguments, result, IF, caller stack, each MSR and callee register, and every
subject/guard byte. These 508 rejection checks mutate saved observations only;
they do not execute altered images or add guest/native call credit. Replaying
them again does not count as an additional producer campaign.

Both legacy provider compilations and complete symbol-alias proofs are
retained and replayed from actual object bytes. The saved command journal
includes all six fixture build operations and four QEMU invocations. A saved
receipt with changed bytes, extra/missing artifacts, altered results or a
changed source/tool fails readback.

## Commands

New producer outputs must not already exist. Retained candidate and baseline
build paths and toolchain installations must remain available.
On a host with a full `/tmp` quota, set `TMPDIR` to a separate writable
directory before invoking the campaign so both GCC and in-process temporary
decoders use it. Preserve failed attempt directories and choose a new output
for each retry.

```sh
python3 -I -S -B tests/test_disk_init_fault_controls_arena.py
python3 -I -S -B tests/test_guest_disk_init_fault_controls_arena.py \
  --runtime-report /absolute/fault-controls-runtime102/report.json \
  --qemu /absolute/qualified-qemu/runtime/run-qemu \
  --qemu-binary /absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /absolute/new-arena-fixture-output
python3 -I -S -B tests/test_guest_disk_init_fault_controls_arena.py \
  --verify-report /absolute/new-arena-fixture-output/report.json
```

The local suite has 14 integrity tests. Synthetic parser records in those unit
tests earn no native or guest execution credit.

## Actual execution and independent replay: 2026-12-27

The second producer and a separate-process saved replay both passed on ai395.
The producer ran all four fixture boots and all 196 native calls in 327.236
seconds. Its immediate saved readback and the independent replay each checked
all 196 records in four raw streams (51,808 bytes), the complete original
image binding and all 508 saved-observation rejection controls. The saved
replay performed zero new boots, native calls or HIA compilations. Both
processes exited zero with complete, durable, untruncated logs.

The first attempt failed at GCC assembly because the host `/tmp` quota was
exhausted. It completed four legacy HIA compilations and zero guest boots.
The successful retry used a fresh output and an owned `TMPDIR` under
`/home/qq`; all three executing source files were unchanged. Both attempts,
including every first-attempt report, compiler object, snapshot and error log,
are retained. There were eight actual HIA compiler invocations across the two
attempts, four of them in the successful campaign.

Evidence is in `validation/runtime102-arena-20261227/`. The complete archive,
`raw/arena-producer-r2.tar.xz`, is 2,441,284 bytes with SHA-256
`fc790fad6646afe9889325d95b06ab35cbeee9b9a1e53fd3fe25de01b1f05c8d`.
All 1,283 member names, bytes and modes were checked remotely against their
original files and locally after transfer. The actual producer report is
391,328 bytes with SHA-256
`ed1e79901384b5f4dc36146d5776bebc33f83157e454963c22f999b4aca5b829`.
The archive retains the complete generated fixture corpus and executing
adapter sources. External runtime builds, selected arena objects, compiler
installations and QEMU dependencies remain at their retained paths and are
not claimed as bundled archive contents.
