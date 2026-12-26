# Integrated HIA owner terminal release v2

This version moves quiet-state admission and the subsequent lease release into
one HIA function. It builds on the qualified v1 nonreturning control-stack
terminal. The original v1 source, native reports, reader and retained campaign
stay unchanged. This remains a fixed one-BSP experiment with permanent task
allocations; it does not authorize physical reclamation or production adoption.

## Native contract

The composed program retains all 28 normalized owner function bodies and appends
the quiet bank reader as `f28`, the quiet predicate as `f29`, and the integrated
release function as `f30`. The original 12 exports remain, with two additions:

| Export | Arguments | Result |
| --- | --- | --- |
| `hia_owner_terminal_quiet` | none | zero when the complete fixed-BSP quiet predicate accepts |
| `hia_owner_terminal_release` | registration, expected held epoch | next even epoch on release; zero on refusal |

`f30` first calls `f29`. Only a zero quiet result reaches the unchanged
`f21(registration, expected, 1)` function. A dirty-state refusal returns zero
without entering `f21`. A stale token can pass quiet admission but still return
zero from `f21`. There is no intervening assembly branch deciding whether the
lease operation should run.

The caller must already have abandoned managed task stacks without retaining a
return continuation and detached their old dispatch routes. Quiet interrupt
state alone does not establish those lifetime premises. The fixture preserves
its independent control-stack transition, route detachment, immutable task
allocations and final physical-state observations.

## Versioned caller and decisive dirty control

`tools/x86_owner_terminal_release_source_v2.py` derives the new fixture from the
complete qualified v1 caller at SHA-256
`586982e24dfbfd99714db644dcc8b9b409e9fee5791c17ddb3957a46131bdb9c`.
Two call targets change from the public `f21` alias to the integrated export,
and one exact insertion adds a dirty-admission transaction. Additional counters
are appended after the complete original storage. Reversing the recorded source
edits recovers every parent byte.

The actual dirty transaction runs after genuine native IRET and the control-stack
handoff. It keeps IF clear, a valid registration and held epoch 3, and zero timer
initial/current counts, but sets the timer LVT to `0x51` so its mask bit is clear.
That state is not refused by the bare `f21` IF/APIC context check. The integrated
entry must call the native quiet body, observe its status 5, return zero without
entering the native lease body, and leave epoch 3 and the dirty LVT unchanged.
The assembly fixture then restores the masked LVT `0x10051`.

The following healthy transaction must observe native quiet status zero, enter
the unchanged native lease body and release epoch 3 to 4. A final stale retry
must pass quiet admission, enter that same lease body and return zero with epoch
4 intact. Complete registration, triad and both task allocations are retained
and independently checked across the entire terminal sequence.

## Evidence binding

The native builder proves complete source composition, original 93,472-byte
owner core preservation and 2,579-byte quiet core preservation. It binds the
relocated export wrappers and exact private call targets. The versioned guest
builder separately disassembles the linked complete object to derive wrapper
stack sizes, private body entries, and both internal call-return boundaries.

The trace reader requires the complete dirty/healthy/stale native chain. It
checks full-width public arguments/results, internal quiet and lease results,
exact nested control-stack geometry, IF and control registers, and preserved
nonvolatile registers. The dirty path must contain no native lease-body entry.

Tracing the private lease entry also exposes the original first-IRQ acquisition.
The new reader binds that private entry to the existing public acquire/return
pair and validates its stack geometry. It records that additional actual call
separately, then sends every original prefix record unchanged to the retained
IRQ reader. This is an explicit observation partition; the actual private call
is retained and counted, not discarded as a zero-credit notification.

The independently established icount stopped-TB binding remains unchanged. Only
proven unexecuted notifications receive zero credit. The physical reader reuses
the complete v1 checks and additionally verifies dirty result zero, epoch 3
before/after the refusal, and unmasked LVT `0x51` before/after the native call.

## Qualification and reproduction

The 12 versioned reader/source test methods pass, alongside the native builder's
21 source/object controls. These synthetic controls add zero guest executions.
The actual native PC/Q35 campaign passes on its first fresh two-machine attempt:
2 guest boots, 16 genuine hardware IRQs, 6 integrated export calls, 2 native
terminal releases, 2 dirty admission refusals, 2 stale release refusals and 10
native quiet-body calls. Both independent final readers and separate-process
saved replay pass; the replay adds zero new executions.

Each machine's actual dirty call reports private quiet result 5, public result
zero and no private `f21` entry. Its healthy call reports quiet zero and private
`f21` result 4; its stale call reports quiet zero and private `f21` result zero.
The final epoch is 4 and all complete v1 physical checks still pass.

The retained report is `/mnt/data/owner-terminal-release-v2-live-r1/report.json`,
SHA-256 `ac132325797fb1aaa80beb02371724c92200c901c74dd4878de27854a56078eb`.
The linked ELF32 image is 136,364 bytes, SHA-256
`1e9e873589b7a9bbe827014e3f27c842cfefb1316a79acac44bd3762354fcc50`.
The native input is the twice-compiled frozen
`terminal-release-native-v2-r2/report.json` object; no development probe or older
native report is substituted for it.
The [portable raw evidence package](../validation/native-owner-terminal-release-v2-20261226/README.md)
contains the complete guest artifact census and actual provider build records.

```sh
python3 tools/x86_owner_terminal_release_source_v2.py
python3 -m unittest discover -s tests -p test_x86_owner_terminal_release_evidence_v2.py -v
python3 tests/test_x86_owner_terminal_release_qemu_v2.py \
  --owner-report /absolute/owner/report.json \
  --rf-compiler-dir /absolute/kernel-rf-compiler \
  --release-report /absolute/integrated-release/report.json \
  --qemu-report /absolute/qemu/report-r1.json \
  --output /absolute/integrated-terminal-live
python3 tests/test_x86_owner_terminal_release_qemu_v2.py \
  --verify-report /absolute/integrated-terminal-live/report.json
```

The runner retains the explicit QEMU 10.0.13 clock profile
`-icount shift=3,align=off,sleep=off`, exact canonical runtime-role qualification,
and full raw/QMP/physical/source artifact census. It does not combine successful
pieces from failed attempts. Saved replay adds zero native or guest executions.

SMP, general IRQ/NMI/SMI teardown, allocator reuse, epoch reacquisition, user/FPU
state lifetime and default-runtime integration remain outside this bounded
qualification. Whole-Linux acceptance remains HOLD.
