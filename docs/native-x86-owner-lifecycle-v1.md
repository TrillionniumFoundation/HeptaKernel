# Native sequential owner lifecycle, version 1

This opt-in campaign executes the existing, complete qualified 28-function
owner object through its registration initializer, f19, and exact epoch
transition export, f21. It supplies sequential initialize, acquire, release
and reacquire evidence under an independently established CPL0 control-stack
fixture.

The accepted 2026-12-26 campaign consists of two genuine QEMU boots, PC and Q35.
Each boot contains 71 fresh regions, 169 observation actions and 134 actual
native calls. The combined results are 64 successful initializations, 22
successful acquisitions, 20 successful releases and 162 native refusals. Every
call has an actual filtered CPU entry and return; full 64-bit RAX and arguments
are compared with retained memory records and independent reference results.
The two deliberately corrupted held registrations remain held after release
refusal, accounting for the difference between acquisition and release counts.

This is sequential lifecycle evidence for regions whose managed task stacks
were never entered. It does not establish task termination, release after a
real IRET handoff, physical reclamation, interrupt nesting, SMP exclusion, NMI
exclusion or protection from DMA or uncooperative writers. The normal two-task
IRQ campaign and the 438 current-frame host cases remain separate evidence.
No HIA source, compiler, previously qualified object, old report or default
runtime graph is modified.

## Why CPL0 and these two exports

The initializer and lease-step paths read RFLAGS, the APIC MSR and APIC MMIO.
Running their successful paths as a normal host process would not exercise
their contract. This fixture boots directly into long mode on one vCPU and
invokes the actual exported native functions:

| Operation | Native export | Meaning in this campaign |
| --- | --- | --- |
| Initialize | hia_owner_lease_initialize / f19 | Validate fresh R80, epoch E8, triad24 and disjoint task-stack ranges; publish free token 2 |
| Acquire | hia_owner_lease_step / f21, op 0 | Compare the exact current even token and advance to held odd |
| Release | hia_owner_lease_step / f21, op 1 | Compare the exact current odd token and advance to the next free even token |

A token is a nonreused sequence value in the supplied cooperative protocol.
It is not a capability, allocation ownership grant or evidence that old
continuations have stopped. The native token domain rejects values below 2,
values at or above 2^64 - 2, wrong parity and operations other than 0 or 1.
A successful step returns the full-width successor and changes only E8.
The last admissible held token is 2^64 - 3; releasing it produces the
exhausted free value 2^64 - 2. Further acquisition is refused, with no wrap.

The primary case executes initialization 2, acquisition 3, release 4,
reacquisition 5, release 6, acquisition 7 and release 8, interleaved
with replay, stale-token and wrong-parity refusals. Other fresh cases cover
every registration word, nonfresh epochs, malformed triads, overflow and
overlap geometry, live IF/APIC refusal, immutable-registration corruption,
held-state quarantine and full-width token bounds. Three boundary cases
explicitly seed an epoch after genuine initialization. They test actual
native arithmetic and comparison at 2^32 + 2, 2^63 and 2^64 - 4; they
do not claim to have naturally executed that many generations.

## Physical premises and observation

The observer stack has 64 KiB and separate low/high canaries. It is outside
all managed regions. Each fresh region contains R80, E8, triad24, two complete
16 KiB managed stack allocations with initialized raw160 frames, and padding
canaries. No managed frame is used as a continuation or stack pointer.

Successful operations execute with IF clear, the legacy PIC masked, the local
APIC timer masked and unarmed, the APIC ID zero and all observed APIC ISR/IRR
banks empty. The refusal cases deliberately set IF or disable the hardware
APIC before the native call and restore the quiet fixture afterwards. When
the APIC is disabled, the observer records that MMIO was not read; zeroed
unobserved fields do not count as hardware observations.

QMP stops the completed guest, reads CPU and interrupt-controller state, then
dumps the entire physical image in the same stopped interval. The reader
checks strict QMP request/event/reply chronology against the retained raw wire
messages. It verifies the page tables, all IDT gates, the final control-stack
HLT and the fixed GDT. The only accepted immutable GDT change is the processor
setting the data descriptor's accessed byte from 0x92 to 0x93.

For every action, the reader checks both core states, all resolved arguments,
the original and final complete regions, context snapshots and the actual
native CPU boundaries. Per board, 4,693,952 bytes of original/final region
storage are compared. All bytes outside R80/E8/triad24, including both raw
frames and canaries, must remain unchanged.

The complete 95,616-byte aliased owner object is linked without pruning.
All 12 public exports must have one consistent text offset. Its entire
94,510-byte .text must match the linked image. Complete guest text snapshots
before and after the campaign must equal both the ELF text and the stopped
physical image. The C observer supplies inputs and records outcomes; no native
return-value oracle is embedded in it.

The frozen stable specification and independent event/data reference model
are run on their own predicted prior state. Native returns and post-states
are not supplied to either oracle. The models must agree before their
expectations are compared with the observed native data. Reference CAS events
are not counted as native instruction executions.

## Retained failure and repair

Two earlier attempts remain in the evidence package.

* Attempt r1 was rejected before building or booting. Module lookup selected
  a copied runtime qualifier at a different absolute path from the existing
  qualification receipt. Explicit support-root precedence restores the
  already qualified source identity; no qualification check was relaxed.
* Attempt r2 completed one PC guest, then failed the existing exact APIC
  context check. Hardware APIC disable had also cleared software enable in
  SVR. Restoring only the APIC MSR left SVR 0xff instead of the required
  0x1ff. The new observer restores the originally observed masked/unarmed
  timer, TPR and SVR after restoring the MSR. The failed source snapshots,
  image, entire physical buffer, QMP and CPU trace are retained. No HIA or
  native object change was needed, and the reader's acceptance conditions
  remained unchanged.

Attempt r3 passed on both boards. A separate saved readback revalidated its
original qualified dependencies and reproduced every observation without a
new guest or native execution.

Thirteen copied-data controls reject truncated high-word returns, matching
forged trace/return pairs, changed epoch post-state, writes on refusal, final
canary damage, changed original frames, a managed-stack context pointer,
IF-enabled release, an unmasked timer, a pending ISR bit, loaded native-text
damage, changed initial text snapshots and missing native return trace
boundaries. Each mutated copy has updated file hashes; rejection therefore
comes from the semantic evidence checks. These controls confer zero guest
execution credit.

## Exact accepted identities

| Artifact | SHA-256 |
| --- | --- |
| Whole aliased owner object, 95,616 bytes | 605b390c472448427269ddbadef2db9af6b5eb355357ce02a04cca3816dbc19a |
| Whole native text, 94,510 bytes | 86bb7d4657497b01b530469d387a3f9a34c4721ed7c2cecc1055149e60b78a0f |
| Final guest ELF64, 139,512 bytes | e9f03aa474ad75229ff9326539c82dfe1d78feef210b903059646ee716238d81 |
| Final guest ELF32, 138,840 bytes | 0b5c96bdbba50c1c3b234a3db20e74b45b3b38806853ed9cc748f2ee12c6dead |
| Accepted campaign report, 1,247,413 bytes | d9d1b0414869bf92bf294af8822d03bf83b473e65fdaf3583975a0eb537edba0 |

The committed validation manifest supplies file-level source, command,
readback, control and archive identities. The archive includes original
observations and source snapshots. Separate original owner-compiler and QEMU
runtime qualification receipts are dependencies; the bounded archive does not
bundle the entire compiler bootstrap tree or installed QEMU package runtime.
Saved reports retain their original absolute paths and must not be
misrepresented as a relocatable, self-contained toolchain.

## Running the opt-in campaign

The driver requires the complete original owner qualification report and a
qualified QEMU runtime report. The --support-root argument names the source
tree that owns that QEMU report and the strict QMP support. Fresh builds and
controls require new output directories and refuse to overwrite an existing one.

~~~sh
python3 tests/test_x86_owner_lifecycle_qemu.py \
  --repository /absolute/HeptaKernel \
  --support-root /absolute/qualified-support-tree \
  --native-report /absolute/owner-native/report.json \
  --qemu-report /absolute/qemu-runtime/report.json \
  --output /absolute/new-lifecycle-run

python3 tests/test_x86_owner_lifecycle_qemu.py \
  --repository /absolute/HeptaKernel \
  --support-root /absolute/qualified-support-tree \
  --verify /absolute/new-lifecycle-run/report.json

python3 tests/test_x86_owner_lifecycle_saved_controls.py \
  --repository /absolute/HeptaKernel \
  --support-root /absolute/qualified-support-tree \
  --report /absolute/new-lifecycle-run/report.json \
  --output /absolute/new-lifecycle-controls
~~~

Equivalent opt-in targets are provided by
'make -f tools/x86_owner_lifecycle_native.mk': owner-lifecycle-native,
owner-lifecycle-verify and owner-lifecycle-saved-controls.
The new fragment does not alter the repository's default Makefile.

## Remaining lifecycle boundary

Before claiming a real task-exit release, a separate fixture must establish
that timer delivery has been stopped or masked, any required EOI is complete,
and execution has made a nonreturning transition to an independent control
stack. No return address, pending interrupt or other future continuation may
still depend on either released frame. That boundary requires its own actual
hardware observations and failure controls. Neither callback RET, a stopped
host observation nor the sequential bootstrap fixture proves it.

