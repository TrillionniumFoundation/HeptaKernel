# Complete callback owner in the actual disk-init image

This candidate selects `native_disk_init_callback_complete_v1` in a separate
kernel image. It retains all 102 original whole native objects and appends the
qualified completion owner as object 103. The original dispatch, finish and
exit-publication objects remain bound inputs. The actual assembly caller
selects the new completion owner.

The HIA source and memory contract are specified in
[`native-disk-init-callback-complete-v1.md`](native-disk-init-callback-complete-v1.md).
This image work changes no compiler or completion source and performs no new
native compilation. It verifies the actual linked caller, image, stack and
privileged execution separately from the earlier 274-call host qualification.

## Actual bounded result

The frozen 103-object image passed all four fresh production guest cases.
The unchanged observers and explicit native entry/return traces agree on
204 syscall entries, 202 completed user returns and two terminal publications:

| Actual guest | Syscalls / complete-owner calls | User returns | Terminal publications |
| --- | ---: | ---: | ---: |
| PC normal, variant a | 66 | 66 | 0 |
| Q35 normal, variant b | 88 | 88 | 0 |
| PC exit 60, input status 257 | 25 | 24 | 1 |
| Q35 exit 231, input status -1 | 25 | 24 | 1 |
| Total | 204 | 202 | 2 |

The passing run has 408 raw native boundary records and no stopped notices.
All 619 recorded source identities and 1,274 guest artifacts remain bound.
The guest report is 3,657,985 bytes with SHA-256
`a6306e13287f3d9275f9452bebbfa5a361ddd2fdb51724bcd994fa085e18d2f5`.
The loader image is 2,523,196 bytes with SHA-256
`93bf531eb45e6a06b6b760f1df9757c037ce89bf0417a9e97276905b9b9cb128`.

This four-case candidate result is separate from the complete baseline34
matrix and later consumer groups. It does not select a new default runtime.

## Complete image and build attribution

`tools/build_disk_init_callback_complete_v1.py` first runs the original
runtime102 verifier, in a separate interpreter, on the original runtime102
report. The original verifier retains its original source roots and
101-object baseline. The new image has its own verifier; no old verifier is
given a different object count or invented legacy labels.

The candidate binds every original and appended native text byte, public
export, all 130 original external native call relocations, and the complete
original HIA metadata aggregates. Both ELF64 and loader-facing ELF32 must
contain identical allocated sections and load segments. The complete assembly
object and its relocations are independently bound to both images.

The linker, initial writable bytes, original writable resident roots,
0x400000 writable arena start and 0x4d2000 kernel end are retained exactly.
The owner adds no resident root. Actual assembly CALL sites decrease from 26
to 25; this inventory is independent of the retained native import graph.

Build readback requires the exact tool inventory and baseline tool identities,
complete argv, command order, log pathnames, temporary directory and sealed
descriptor order. It explicitly preserves `full_linux_acceptance: HOLD` and
the separate default profile. Empty tool inventories, altered commands and
report-only promotion are rejected.

Native component readback recreates all 274 ordered cases and every SHAKE
before-page, including its deterministic word overrides. It binds each index,
name, argument, complete before/after page and full-width result, recomputes
the normal/terminal/error/refusal and differential totals, and rebinds the
three exact original differential providers. Repeating one valid case cannot
stand in for the full catalog.

## Callback transport and stack

`tools/check_disk_init_callback_complete_v1_stack.py` constructs every byte
from callback entry through its normal RET and terminal halt. It binds saved
registers, alignment and CLD; original observation and bridge arguments; all
six completion arguments; full-width outcome checks; the frame reload; every
saved-register restore; RET; and terminal CLI/HLT.

The original native capture release, GS descriptor construction and physical
root checks remain prerequisites. Debt is derived from actual capture and
callback instructions: 224 bytes before the completion CALL and 232 bytes at
native entry. The captured frame occupies the separate top 160 bytes of the
syscall stack. Selected roots are aligned, pairwise disjoint and within the
actual admitted image.

The unchanged machine-code analyzer covers observation, bridge, completion
and same-stack refusal, and applies the three-times-peak plus 4096-byte policy
to the existing 262144-byte syscall stack. Boot and HIA fault-control proofs
also run against all 103 objects.

ELF32 stores `SHN_ABS` constants such as `HIGH_ALIAS` in 32-bit symbol fields.
The checker binds that format-width representation while requiring the full
symbol-name inventory and exact allocated code/data addresses. An initial
checker attempt incorrectly compared that absolute constant as a 64-bit
ELF32 value. The failed attempt is retained separately; it ran no guest and
changed no HIA source, object or assembly caller.

## Guest observations and saved replay

`tests/test_guest_disk_init_callback_complete_v1.py` defines four fresh disk
boots using the captured, pinned QEMU runtime:

| Board | Original stimulus | Completion |
| --- | --- | --- |
| PC | Variant a | Normal user returns |
| Q35 | Variant b | Normal user returns |
| PC | Process plan ending in syscall 60, input status 257 | Terminal publication and halt |
| Q35 | Process plan ending in syscall 231, input status -1 | Terminal publication and halt |

The original whole-state observers compare runtime diagnostics, raw frames,
process/VFS state, user pages and stack, page tables, descriptors, device
snapshot and immutable loaded bytes. The original driver captures the machine
through external QMP. Complete launch commands, ordered QMP journals, raw
CPU/PIC responses and physical dumps are independently bound.

An external launcher adds filtered QEMU execution tracing. Every completion
call must have an ordered native entry/return pair. Entry checks bind all six
actual machine arguments, CR3, stack pointer and interrupt/direction
exclusion. Return checks bind the full-width action and restored callback
stack pointer. Both old dispatch/exit exports are also traced and must receive
no entries. Guest kernel text and backing disks are not patched.

The qualified QEMU can emit `Stopped execution of TB chain before ...` after
a trace notice but before executing that translation block. The reader gives
such a notice zero execution credit only when the complete CPU/TB header,
host block address, guest instruction, symbol and entire architectural CPU
dump equal the immediate retry. It admits no intervening event. The single
anchored `CCS/CCD/CCO` line may change when QEMU materializes its internal lazy
flags; the actual RFLAGS, every GPR, control and segment register, descriptor
root and all other printed architectural bytes must remain identical.
Different TB flags are refused, and duplicates without the explicit stopped
notice retain their ordinary count and ordering checks. All raw records and
zero-credit notices remain in the report.

The first PC run passed its full-state observer but the initial trace reader
refused 133 raw notices for 66 calls. The extra record had this explicit
stopped-before-execution notification and identical architectural state. That
complete failed run and original reader source are retained separately. The
new reader also replays its original 133-record log as 132 actual boundaries
and one zero-credit notification.

Saved readback reruns the complete observers and every native trace check
without executing another guest. Actual execution counts and saved-data
checks remain separate in the evidence.

A fresh-process replay also exposed the original paging observer's integer
dictionary keys in `anonymous_memory.actual_table_words`: JSON serializes
those address keys as strings. The new wrapper canonicalizes the complete
observation through a JSON roundtrip before either storing or comparing it.
No field or value is omitted. The earlier four-case run, original wrapper and
both failed saved-replay commands are retained separately; a fresh four-case
run uses the corrected wrapper and unchanged image.

## Refusal controls

`tests/test_disk_init_callback_complete_v1_image_controls.py` verifies the
original candidate first, then changes copied images and refreshes their
ordinary image, loaded-native and allocated-text receipts. Sixteen image
controls cover incorrect arguments, 32-bit guards, refusal destinations,
frame reload, saved-register corruption, missing RET/CLI/HLT, disagreement
between ELF formats, an omitted owner and changed original native text.

Twelve additional report controls exercise scope promotion, empty tools,
changed argv or temporary roots, omitted sealed descriptors, repeated cases,
changed before-pages or arguments, missing differential results, incorrect
category totals and replacement of an original reference provider by another
real provider with a valid file receipt. These invoke the same semantic
contracts as normal readback. No changed image or native function is executed.

`tests/test_disk_init_callback_complete_v1_trace_controls.py` first replays the
four original saved guests, then mutates retained trace copies. Twenty-seven
refusals cover genuine repeated entry, missing or extra entry/return,
reordering, wrong arguments or full-width results, unbound or malformed
notifications, intervening events, changed CPU/TB headers, and altered GPR,
stack, IP, RFLAGS, descriptor, control or segment state. Missing and repeated
lazy-flags lines are also rejected. Two synthetic positive controls exercise
an explicit unchanged retry and lazy-flags materialization, with zero new
native or guest execution credit.

## Reproduction and scope

```sh
python3 -I -B tools/build_disk_init_callback_complete_v1.py \
  --baseline-report /original/runtime102/report.json \
  --native-report /qualified/callback-complete-v1/native/report.json \
  --output /new/callback-complete-image

python3 -I -B tests/test_guest_disk_init_callback_complete_v1.py \
  --runtime-report /new/callback-complete-image/report.json \
  --qemu /captured/qualified-qemu/runtime/run-qemu \
  --qemu-binary /captured/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /new/callback-complete-guest

python3 -I -B tests/test_disk_init_callback_complete_v1_image_controls.py \
  --runtime-report /new/callback-complete-image/report.json \
  --output /new/callback-complete-image-controls

python3 -I -B tests/test_guest_disk_init_callback_complete_v1.py \
  --verify-report /new/callback-complete-guest/report.json

python3 -I -B tests/test_disk_init_callback_complete_v1_trace_controls.py \
  --guest-report /new/callback-complete-guest/report.json \
  --output /new/callback-complete-trace-controls
```

Use an owned temporary directory on a filesystem with space for assembler and
decoder temporary files. The builder records and verifies that directory for
every subprocess. This changes no generated kernel code.

This bounded completion candidate does not establish general process lifetime
management, freeing of active mappings or PMM claims, nested entry, SMP, or
full Linux acceptance. Terminal completion retains the active kernel stack,
descriptors, page-table backing and process/runtime roots through the halt.
