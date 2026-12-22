# Retained directory FD ownership in an ext2 device guest

This opt-in fixture connects the unchanged typed directory FD owner to the
existing five-object ext2 device composition. A privileged HIA snapshot owner
reads an immutable disk through PCI and virtio. The ordinary HIA FD owner then
retains the canonical descriptor/OFD graph, typed directory bindings and shared
cursors while calling the unchanged directory coordinator and its three
providers. These are six real native objects, with five ordinary import edges.

The fixture is separate from the default runtime. It supplies an internal
directory-open entry with a selected inode and an already admitted resident
output buffer. It does not implement pathname lookup, hardware syscall entry or
faultable user copy. Its non-HIA assembly owns Multiboot startup, initial test
state, request-word stimulus and byte observation. The directory algorithms and
FD/OFD state transitions execute in the HIA objects.

## Combined current-source qualification

The merged cohort is based on commit `5221dd884bb907741b63c73abfa0c52c34668330`.
It keeps both original 40-call lifecycle histories, including their regular
binding, tombstones and continuously retained output. Four additional histories
walk the original 1,024-, 2,048- and 4,096-byte-block images, including root and
lost+found, and the independent complete 1 MiB directory. All six histories run
on PC and Q35. The main Make variable interface remains `EXT2_FD_GUEST_*`.

The original `plan()`, `canonical()` and owner-object validator are unchanged.
A reference-only comparison also checks all 80 original model returns, complete
contexts and outputs against the published implementation before any new native
execution. That comparison has no native or guest execution credit.

The actual combined fresh campaign passes 12 guest boots, 332 owner entries,
12 privileged snapshots and 147,464 sector completions. It compares every byte
of 443,615,744 owner-context bytes and 1,359,872 output bytes. The whole-directory
walks contain 2,718 records across both boards: the original 81-record real root
and 3-record tombstone directory, the three real images' 249 root/lost+found
records, and the complete 1,026-record maximum directory. These are execution
counts; the real 1-KiB root is intentionally exercised in both the old lifecycle
history and its additional complete-walk history.

Twelve subject compiler executions produce two identical copies of each of the
six objects. One Core compilation produces the unchanged admission gate, which
is actually called once in the fresh campaign. Saved verification independently
rereads all 12 traces, 332 owner returns, source and tool identities, every object
and final linked image, and all stack proofs. It calls the original native gate
once and launches zero new guests or subject compilers.

The supplemental request plans contain only the same five input words as the
original plan. A bounded independent reference expands the full-walk request
groups before compilation. The guest receives no expected result, cookie or
post-state. Each complete observed record list must equal the independently
parsed directory, followed by an actual EOF return. All histories retain both
context and output continuously between calls.

### Stack and observation additions

Every one of the six newly linked ELF64 images receives a separate complete
native disassembly and reachable stack proof. The helper binds the actual
decoder bytes and derives the debt through all three owner entries and the
privileged snapshot. It checks 182 reachable functions and 39,169 instructions,
with an 18,360-byte native chain. The actual fixture entry debt is 24 bytes;
adding a 64-byte guard and 4,096-byte reserve requires 22,544 bytes within the
262,144-byte stack. Unknown stack operations, recursion and unsupported edges
remain refusals. This is not a proof of arbitrary pointer safety or interrupt
and fault stack capacity.

The new version-two trace retains the complete version-one observations and
also emits the snapshot's actual pre-call stack pointer. Direct call sites,
the initial stack allocation instruction and observed entry stack pointers bind
the caller allowance. Snapshot arguments retain the original five-register
contract. All six native texts, their rel32 edges and the ELF64-to-ELF32
conversion are checked before execution and against the loaded guest bytes.

All seven original observer refusal controls are kept. Two added controls alter
an actual call-site address and the retained shared cursor after a partial read.
Nine controls pass without additional guest execution. The unchanged standalone
stack helper and its earlier refusal evidence remain available in the
[independent cohort](../validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2/README.md);
the combined proof is recomputed for these new linked images, not transferred
from that historical qualification.

## Earlier qualifications

The [complete execution capsule](../validation/native-ext2-dir-fd-owner-guest-20261222/README.md)
retains all original cohorts, saved verification and independent archive readback.

The original successful R3 generation passes four actual PC/Q35 boots and 160 owner
entries, plus four native device snapshots and 40,964 sector reads. Its complete
comparisons cover 213,790,720 owner-context bytes, 655,360 output bytes,
20,973,568 image bytes and 1,009,876 loaded native-text bytes. The two images use
the same six compiled objects, each compiled twice; the ordinary gate is compiled
once and invoked once. All seven observer refusal controls pass.

Separate saved verification re-observes all four traces and all 160 original
owner entries. It performs one native gate call and zero new owner calls,
subject compilations or guest executions. Both failed earlier generations are
preserved and receive zero qualified-guest credit. Across the original R1–R3
generations, six guest processes actually ran; four belong to R3.

The [R4 current-closure qualification](../validation/native-ext2-dir-fd-owner-guest-20261222/current-closure-r4/README.md)
repeats the same four boots and saved verification after an upstream merge added
one globbed toolchain-lock input. R4 binds 96 source inputs; all 95 R3 input bytes
and all six original object byte strings are unchanged. The strict refusal of
R3's 95-input report under the expanded checkout is retained. R4's fresh and
saved checks both pass without changing the runner or source checks. Its four
additional qualified boots repeat the same behavioral coverage.

## Retained lifecycle

Each boot initializes the 8,992-byte canonical graph once, including one existing
regular-file binding. The assembly writes only the four request words between
owner calls. It does not reset the owner context, output, canonical state, typed
rows or mirror between steps. The observer independently predicts every complete
context and output, then consumes the actual recorded bytes as the next step's
input.

The two original 40-call input plans cover initialization, read-only directory open,
capacity refusal, `dup`, `dup2`, `dup3`, close-on-exec flags, shared cursor
observation and rewind, replacement of an existing regular binding, an
independent second open, nonfinal close, final close and slot reuse. It checks
that the shared aliases retain one cursor, the independent open starts at zero,
final close clears the typed row, and reuse advances the canonical generation.
Eight full-sized reads after reuse enumerate all records in the selected fixture;
repeated EOF calls preserve canonical state and its generation, and an additional
zero-capacity call observes EOF. Directory read and invalid-FD
refusals and repeated initialization are also observed.

The original lifecycle images are the locked 1-KiB-block e2fsprogs root directory
and an independent raw-format image with leading, intervening and trailing
tombstones. The same input plan runs on PC and Q35. The real root contains 81
live records and requires three positive directory batches; the tombstone directory has
three live records. Expected return values and post-call state are absent from
the guest's request plan.

## Complete code and state binding

The original Core, Kernel, Views and Disjoint tool qualifications are reread.
Each of the six objects is compiled twice with empty `PATH`; both complete
outputs must be identical. The existing ordinary HIA prelink gate admits the
five ordinary objects, all 12 public ABI records and all five import edges. The
privileged snapshot retains its separate original object binding.

Before each boot, the verifier checks both linked ELF64 and converted ELF32
images, all allocated sections and load segments, the complete text of all six
objects and every allowed relocation. It binds the three owner entry call sites
and snapshot entry, the initial canonical bytes and the entire fixed request
plan. The loaded guest emits every native text byte, including alignment, for a
second comparison against the bound executable.

Every completed owner call emits the full 1,336,192-byte context, full 4,096-byte
output, their guards, returned value, entry identity and call counters. The
context comparison includes all authoritative header, typed-row, canonical and
mirror bytes and all private scratch. The final trace additionally emits the
complete loaded disk image with guards, device context, native text, original
input plan, initial canonical bytes and stack-bottom guard. Callee-saved
registers, stack-pointer restoration, direction/interrupt flags and fault count
are checked in the guest. The disk is exposed read-only and its host bytes are
reread after execution.

The observer checks controlled device fields and valid polling observations;
some PCI metadata and poll count remain platform observations rather than
fixed expected bytes. Dynamic calls inside the ordinary composition are not
individually instrumented. Their five edges are statically bound and the full
composed effects are observed through the owner entries.

Seven preserving controls alter an actual return, typed binding, canonical
cursor, canonical mirror, output guard, loaded code and trace length. All must
be refused without another guest execution. Saved verification rechecks source
and tool identities, the complete artifact inventory, linked objects, emulator
qualification and all retained observations. It makes one fresh native link-gate
call and no new subject compilation, owner call or guest boot.

## Reproduction

```sh
python3 -I -S -B tests/test_x86_ext2_dir_fd_owner.py \
  --core-compiler /qualified/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /qualified/views \
  --kernel-compiler-dir /qualified/kernel \
  --disjoint-compiler-dir /qualified/disjoint \
  --qemu /qualified/qemu/runtime/run-qemu \
  --qemu-binary /qualified/qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /fresh/ext2-dir-fd-guest

python3 -I -S -B tests/test_x86_ext2_dir_fd_owner.py \
  --verify-only /fresh/ext2-dir-fd-guest/report.json \
  --output /fresh/ext2-dir-fd-guest-saved
```

Both output directories must be new. The opt-in Make targets are in
`tools/ext2_dir_fd_owner_guest.mk`. A complete combined execution records 12 boots,
332 owner entries and 12 privileged snapshots. The older four-boot histories
remain separately qualified historical evidence. Reports retain actual process
and call counts when execution fails; failed generations are not overwritten.

The first execution encountered a full workspace filesystem. Its guest reached
the final marker, but the saved trace lacked 5,026,531 required bytes. The
whole-context observer refused that trace at call 29 and credited zero qualified
guests. The complete failed generation and original source inputs remain
retained. The observer now rejects an incorrect total trace length before
interpreting any record, and a fresh generation uses a filesystem with capacity.

The second generation produced a complete first-boot trace: all 34 native
returns, contexts and outputs matched their independent predictions. Its final
coverage assertion refused the input plan because the real root needs three
positive output batches, while that plan requested only two. The final input
plan contains eight bounded 4-KiB reads and checks complete concatenated records
and EOF. A separate reference-only preflight passes all 40 inputs for both
images before the fresh guest generation. Neither failed generation is counted
as a qualified guest.

This campaign qualifies the stated immutable-image, single-owner component and
device composition. The outer kernel must separately enforce exclusive
ownership for the graph and mounted image. Default routing, pathname lookup,
faultable user copying, arbitrary seek cookies, concurrency, mount lifecycle
and full Linux acceptance remain separate integration requirements.
