# Native terminal source quiesce and route detachment, v3

This version moves two decisions from the terminal fixture into typed HIA:
the last IRQ's PIC/LAPIC source quiesce and the control stack's complete IDT
and callback detachment. It preserves the v2 integrated quiet-before-release
operation and all original 31 HIA function bodies. The separate architectural
stack pivot remains an explicit caller action.

This is a bounded, fixed-BSP terminal qualification. It does not establish
physical reclamation, storage reuse, SMP quiescence, ordinary process exit,
production-default adoption, or full Linux replacement. Those remain HOLD.

## Qualified result

The first fresh PC/Q35 v3 campaign and a separate-process saved replay pass.
Across the two boots, the reader binds 16 actual hardware IRQs, two native
source quiesces, two wrong-count refusals, two native route detachments and
two wrong-callback refusals. The retained v2 chain contributes six f30 calls,
two successful terminal releases, two dirty quiet-admission refusals and two
stale refusals. There are 18 native quiet-body calls in total.

Both machines independently observe initial count 628550. Supplying 628551
returns 1 without changing the stable hardware fields; supplying 628550
returns 0 and leaves the masked timer unarmed while ISR81 stays set for the
original EOI. The native callback refusal leaves all 4096 IDT bytes unchanged.
The healthy call redirects every gate before the existing native release.

The retained report is
`/mnt/data/owner-terminal-teardown-v3-live-r1/report.json`, SHA-256
`08548963797a55f6fe76d30472580587dba7a6d41cc72aae8d8a2e94d75accb2`.
The guest image is 152716 bytes, SHA-256
`9bace3d2e4d9c63040c12df2a07c11abd056f5a9646fc4880fa553fd52555854`.
It binds 32 source inputs and 83 raw artifact files, plus the report itself.
The source and reader controls pass 15 test methods, including all ISR/IRR
bit disturbances and all 256 gate low/high-word mutation controls. The
separate HIA source and saved-object controls pass 28 test methods, including
post-write failures, CAS races, complete old-core preservation and every new
body, call and wrapper binding. These controls add no guest executions. The
portable raw evidence package is under
`validation/native-owner-terminal-teardown-v3-20261226/`.

## Native contract

The new object appends five private HIA bodies and exports two ordinary SysV
entry points. The previous 96,418-byte internal core remains byte-exact. The
14 previous public wrapper ABIs remain intact; their direct-call
displacements change to account for the new bodies before the wrappers.

| Export | Admitted operation | Success | Precondition refusal | Failed postcheck or partial mutation |
| --- | --- | --- | --- | --- |
| `hia_owner_terminal_quiesce_v3(expected_initial)` | Stop the timer source while IRQ81 is still in service | 0 | 1 | 2 |
| `hia_owner_terminal_detach_v3(reg, old_irq, old_ud, old_callback, failure)` | Redirect the dispatch cell and all 256 complete IDT gates | 0 | 1 | 2 |

The quiesce entry requires IF=0, the admitted CPU0 xAPIC BSP, SVR=0x1ff,
TPR=0, periodic timer vector 81, divisor 3, the exact nonzero initial count,
and a positive current count no larger than the initial count. It checks
every ISR bank against the exact vector 81-only pattern and every IRR bank
against zero. Both legacy PIC masks must already be 255. The admitted writes
repeat those masks, mask the timer, and write its initial count to zero.
Postchecks repeat the hardware predicate, including IF, all ISR/IRR banks,
PIC masks and stopped timer counts. Native EOI remains the original later
operation; quiesce does not manufacture EOI or erase a pending request.

The detachment entry first calls native quiet admission. It binds CR3,
GS_BASE, registration geometry, held epoch 3, generation 8 and code-domain
arguments. Its existing registration observations use same-value CAS reads;
the refusal property is absence of **state-changing stores**, not absence
of an executed CAS instruction. It preflights all 256 gate low and high
words before the changing dispatch CAS. Only vector 6 and vector 81 may
initially be present, with their supplied original handlers and selector 24.
All high gate qwords must be zero. It repeats quiet admission before
publication, installs every failure gate with a comparison against the
admitted old value, and verifies the entire table, callback cell, epoch,
generation and quiet state afterward.

Any nonzero result on the healthy path enters the nonreturning quarantine.
A partial operation is never inferred to be untouched, retried, or released.

## Architectural premises kept explicit

The compiler profile provides `x86.idtr.store`, which emits SIDT to a
16-byte-aligned memory destination. This v3 component does not execute that
operation or allocate a native descriptor-observation scratch region.
Therefore the loaded IDTR
base and limit are **caller premises**, independently read from the actual
CPU trace at every detachment boundary: base=CR3+0x4000 and limit 4095. The
image binder checks that this physical location is the real fixture IDT.
The caller and reader also bind the exact original IRQ, UD, callback and
failure text symbols. The HIA code-domain guard alone does not establish
that symbol membership.

The two original task allocations and registration remain permanently
allocated. After the eighth native IRQ/IRET, actual task0 executes CLI and
the unchanged JMP-based pivot to the separate 64KiB control stack. No CALL
or saved return address crosses that pivot. Route detachment executes on
that control stack; the subsequent native f30 release still performs its
own quiet admission before the unchanged f21 operation.

## Genuine-path fixture and independent evidence

The source derivation is an exact two-span edit of the qualified v2 caller.
Its inverse restores every v2 byte. New observations are appended after all
old allocations. The selected terminal spans contain calls and observations;
PIC/LAPIC quiesce and IDT/callback state changes execute in the HIA object.
Other retained legacy fixture setup, abort and observation code remains
outside this narrowly claimed migration.

Inside the eighth actual IRQ, the caller first supplies `expected_count+1`.
Native quiesce must refuse with 1. Independent hardware snapshots before
and after must agree in every stable field; the live periodic count is
allowed to decrease. The exact expected count must then return 0, with
timer masked and both counts zero, while ISR81 remains set until the
original native EOI. The reader binds the full-width arguments, results,
callback frame, preserved registers and actual position before the eighth
EOI.

On the control stack, the caller supplies `irq_dispatch+1` as the old
callback. Native detachment must return 1, and full 4096-byte IDT copies plus
callback and epoch observations must remain unchanged. The exact callback
then permits return 0. The reader binds all three native quiet calls on the
healthy path and the one admission call before the wrong-callback refusal.
Every resulting gate selects the exact nonreturning failure text symbol.
The detached snapshot must equal the final table after release.

The original v2 reader is retained unchanged. New actual transactions are
explicitly retained and counted in the v3 report, then partitioned for the
v2 reader so that it receives every prior boundary unchanged. Actual calls
are never reclassified as zero-credit notifications. The existing narrow
icount stopped-TB adapter handles only proven unexecuted retries, retains
the original raw trace, and provides a separate normalization receipt.

The campaign uses the same explicit deterministic TCG profile as v2:
PC and Q35, qemu64, one CPU, 64MiB, and
`-icount shift=3,align=off,sleep=off`. The exact signed-package QEMU capsule,
canonical runtime roles, full command, native report chain, source copies,
whole objects, linked image, QMP wire journal, CPU/PIC snapshots and complete
image/BSS dumps are bound in the saved report. Saved replay adds no boots.

## Run and replay

```sh
python3 tests/test_x86_owner_terminal_teardown_evidence_v3.py -v
python3 tools/x86_owner_terminal_teardown_source_v3.py
python3 tests/test_x86_owner_terminal_teardown_qemu_v3.py \
  --owner-report /absolute/path/owner-native/report.json \
  --rf-compiler-dir /absolute/path/kernel-rf-compiler \
  --teardown-report /absolute/path/terminal-teardown-native/report.json \
  --qemu-report /absolute/path/qualified-qemu/report.json \
  --output /absolute/path/fresh-terminal-teardown-run
python3 tests/test_x86_owner_terminal_teardown_qemu_v3.py \
  --verify-report /absolute/path/fresh-terminal-teardown-run/report.json
```

The producer requires a fresh output directory. It retains a launch and
machine record even when boot or verification fails. A source change after
production invalidates saved replay; frozen evidence is not retroactively
promoted to a different implementation.
