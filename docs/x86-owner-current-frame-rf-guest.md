# Fixed-BSP owner/current-frame RF IRQ guest

The unchanged `x86_owner_current_frame_caller_v1.S` now has a complete PC and
Q35 execution campaign using the full 28-function native owner object, the
original qualified timer and initial frame restore, and the separately locked
`hepta.hia.program.kernel-rf.v1` IRQ entry. This is an opt-in qualification
fixture. It does not select a production kernel default.

## Actual result

The retained `rf-campaign-r4` campaign completed with QEMU process exit 0 on
both boards. PC advanced from generation 81 to 96 across a host stop/resume;
Q35 advanced from 81 to 89. Both task progress counters increased. The complete
campaign observed 185 authentic hardware IRQs, 374 native owner calls and 185
native timer EOI calls. It observed 185 selected-frame returns, of which 183
were followed by another authentic IRQ recapturing the previously selected
frame. Each board's final return is excluded from that latter count.

The observer binds actual arguments and complete 64-bit results for f19
initialization, the first f21 acquisition, f27 current-frame admission, f26
selection/mutation and native f4 EOI. It retains complete CPU dumps, genuine
hardware-vector records, four stopped physical snapshots, both complete
raw160 frames, the 80-byte permanent registration, slot state and held epoch
3, task/registration guards, control registers, complete IDT and page tables,
and loaded image bytes. All 54 QMP requests, 14 asynchronous events and eight
physical dump operations are checked against both decoded and exact-wire
journals. Saved replay performs no compiler or guest execution.

## Why the separate RF profile is required

The old 497-byte raw IRQ entry remains unchanged. Actual delivery in the fixed
QEMU environment saved RFLAGS `0x10246` from pre-delivery `0x246`. The old
`0xAD7` mask rejected the hardware RF bit and reached its own UD2 before the
owner callback. A second diagnostic with no exec/cpu tracing, QMP or host
pauses reproduced that failure. Those attempts remain FAIL.

The existing independent RF compiler lock admits only the added RF bit
(`0x10AD7`, required bit 1). Its full native wrapper is 562 bytes, in a complete
586-byte text section. It preserves saved flags. The driver compiles the RF
source twice under an empty PATH and checks the complete original object and
whole text against their fixed identities. The timer and initial restore are
still independently compiled by the original b19 compiler and match their
original complete object identities. No assembly caller source or test macro
is changed.

The observer reads the actual saved RFLAGS value in RDX at the RF gate's
required-flags branch targets, offsets 227 and 521 from the exported entry.
The capture value must equal the genuine pre-delivery hardware flags with RF
set. The selected value must exactly equal the selected task's previous
authentic capture. Only the first never-run parked task1 frame uses its exact
boot-initialized `0x202`. Full raw160 comparisons retain RF and every other
flag; they do not mask it away.

## External observation details

The monitor lets boot calibration run before polling the physical generation
counter while the guest runs. It stops only after sufficient progress and
accepts snapshots only inside a real task loop. A second stopped observation
requires at least eight additional generations and progress by both tasks.
The host never writes guest memory or supplies a frame address to the guest.

Two concrete hardware/emulator details are modeled narrowly. The fixed data
segment descriptor at `gdt+21` changes from `0x92` to `0x93` when the CPU sets
its accessed bit; all other descriptor and loaded section bytes remain exact.
QEMU can log a translation-block notification and explicitly say that it
stopped **before** executing that block. Such a record gets zero execution
credit and must be followed by the identical trace header and architectural
CPU state. Only the strict CCS/CCD/CCO line, QEMU's internal lazy-flags
bookkeeping, may materialize differently; exact architectural RFLAGS remains
required. Both internal lines and every stopped notification are retained.
An unmarked duplicate, changed CPU state, malformed marker or missing retry
is rejected.

The final reader has 24 synthetic negative-control methods. A separate
campaign changed copies of actual retained data, refreshed their identities
and required 22 specific rejections: RF or other saved flags, full-width
generation, predicate/selection/EOI results, physical frame registers,
registration and epoch state, descriptor privilege/accessed bits, IDT and
page-table permissions, duplicate/unmatched/error QMP replies, and broadened
report scope or incomplete tool inventory. These controls add no native or
guest execution credit.

## Running the opt-in gate

Provide the full owner build report, the independently qualified RF compiler
directory and a verified isolated QEMU runtime report. The QEMU verifier
checks a signed Debian package index, every selected package and every
extracted file, then checks the exact wrapper and QEMU binary. Its retained
runtime uses local extraction and does not install system packages or change
global configuration.

```sh
make -f tools/owner_current_frame_guest.mk test-x86-owner-current-frame-rf-guest \
  OWNER_CURRENT_FRAME_REPORT=/absolute/owner-native/report.json \
  OWNER_CURRENT_FRAME_RF_COMPILER_DIR=/absolute/kernel-rf-compiler \
  OWNER_CURRENT_FRAME_QEMU_REPORT=/absolute/qemu-runtime/report-r2.json \
  OWNER_CURRENT_FRAME_GUEST_OUTPUT=/absolute/fresh-guest-output

make -f tools/owner_current_frame_guest.mk verify-x86-owner-current-frame-rf-guest \
  OWNER_CURRENT_FRAME_GUEST_OUTPUT=/absolute/fresh-guest-output
```

Outputs must be fresh directories. The report includes complete file
identities, source snapshots, commands, actual return codes and raw journals.
Failure output is retained. The verifier checks the exact source, tool,
compiler, provider and loaded-image bindings again, including complete report
inventories where the observer consumes them.

## Evidence scope and remaining gates

The deterministic evidence capsule preserves original absolute paths under an
`original-paths/` prefix. It is deliberately non-standalone: compiler build and
admission reports, both qualified toolchains, the pinned repository helpers,
trusted package-verification tools and the complete isolated QEMU runtime are
explicit external dependencies. Paths in original reports are never silently
rewritten. Earlier failed guest/observer attempts are packaged separately,
including the old raw-IRQ RF failure and the observer refinements that
preceded the final complete campaign.

The separate linked-stack proof covers the exact loaded caller and native
objects. The final RF image's bootstrap bound is 7,520 of 8,192 bytes; the
ordinary task IRQ bound is 9,824 bytes. Its conservative task diagnostic and
alignment envelope is 9,840, leaving 6,536 bytes after reserving the lower
canary. This proof does not cover nested faults, NMI, SMI or another CPU.

The fixture holds epoch 3 permanently and never releases or reclaims the
registration. It proves a fixed one-BSP, two-context integer IRQ path, with
the frozen stack/mapping/lifetime preconditions. Production ownership
handoffs, release/reclamation, concurrent CPUs, nested exceptional paths,
broader architectural state, production caller integration and the remaining
Linux acceptance matrix are separate gates. Full Linux acceptance remains
HOLD.
