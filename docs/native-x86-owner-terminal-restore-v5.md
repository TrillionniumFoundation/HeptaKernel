# Native terminal restore-frame handoff v5

V5 replaces the v4 caller's two-instruction cross-allocation stack pivot with
an actual call to the already qualified HIA `hia_restore_frame` provider.
The complete v4 native source quiesce, live IDTR admission, route detachment,
quiet admission and lease-release path remains intact. This is a bounded
control-flow migration on one BSP with permanent task storage.

## Preserved native implementation

The provider remains `src/x86_native_kernel_frame.hepta`, compiled twice with
the pinned kernel compiler. Its source calls `x86.irq.restore_kernel_frame`
and traps if that intrinsic returns. The complete existing 300-byte native
text is retained, including its 44-byte public wrapper at offset 256.
Its text SHA-256 is
`cff46eafd3a1e9fe2da10036041e67ab41f15fca0c4fce0a27b5e24d9e2b07b8`.
No compiler change, new restore implementation or substituted native body
is introduced.

The intrinsic checks nonzero, aligned, low-half canonical frame geometry,
current IF=0 and kernel selectors, the complete target selectors and target
RIP/RSP shape, and the allowed target flags. Its final 28-byte straight-line
path sets RSP to the selected frame, pops all 15 integer registers, then
executes IRETQ. A following UD2 prevents a valid fall-through path.

## Separate terminal frame and permanent old stack

An independent 160-byte frame follows the original `.rodata` contents, with
16-byte guards on either side. The complete frame contains distinct values
for all 15 general-purpose registers, followed by the control-entry RIP,
CS=24, RFLAGS=2, the separate control-stack top, and SS=16. Both the linked
frame and its full loaded bytes are checked. The fixture's existing identity
huge-page mappings remain writable: `.rodata` placement and observed byte
preservation do not assert hardware write protection.

The terminal-switch trace boundary still occurs on the actual selected
`task0_stack_top`, after the eighth genuine IRQ returns through its original
native IRET. Before calling restore, the caller copies all 16,392 bytes of
the task0 allocation into a new, separately bounded BSS observation. It
then reserves 512 bytes downward within that same permanent old stack.
This reservation preserves the last genuine 160-byte IRQ frame at its top.
The native provider performs the cross-allocation RSP change and IRET to
the control stack.

Let `S = task0_stack_top - 512` be the reserved call-site RSP. The complete
native object has exactly these eight old-stack write locations:

| Location | Retained value |
| --- | --- |
| S - 8 | Caller continuation after CALL; it jumps to quarantine if reached |
| S - 16 | Caller RBP |
| S - 96 | Terminal frame pointer in the public argument bank |
| S - 104 | Native wrapper's private-call return address |
| S - 112 | Wrapper RBP, S - 16 |
| S - 120 | Private return-bank pointer, S - 80 |
| S - 144 | Selected terminal frame pointer |
| S - 728 | RFLAGS observed immediately before the native PUSHFQ |

The deepest native write is `task0_stack_top - 1240`, inside the original
16-KiB task stack and clear of its lower guard and last IRQ frame. The reader
reconstructs these eight full-width writes against the complete before-call
stack copy and compares every resulting byte with the final old allocation.
The earlier v4 reader additionally checks complete post-handoff before/after
copies and both original last IRQ frames. All old writes, both CALL-return
addresses and every old frame remain allocated and untouched thereafter.
There is no physical reclamation, reuse or claim that the old stack has no
retained continuation records.

## Actual native execution observations

The trace observes the terminal caller's direct CALL boundary, public restore
entry, private body, the branch target immediately before PUSHFQ and the
branch target immediately before the native RSP assignment. Each public and
private frame, argument bank, return bank, live IF state, loaded IDTR and
control register is bound to the whole linked object and actual CPU state.
The terminal control entry must follow directly and expose every restored
GPR, RSP, selector and RFLAGS value from the independent frame.

The IRET instruction lies inside the final straight-line translation block;
the reader does not invent a separate instruction-boundary trace at its
address. The exact complete native suffix, actual entry into that suffix,
absence of intervening interrupt or exception, and actual resulting control
entry bind the IRET control-flow transition. Neither the wrapper's private
return site nor the caller's old continuation may execute.

The boot-time restore uses the same object and therefore exposes three new
private observation points too. Those are checked as the original bootstrap
call with its task0 frame and RFLAGS=0x202. The extra actual boot and terminal
native records receive explicit receipts and execution counts. Every old
boundary is passed unchanged to the frozen v4 reader. Bound QEMU stopped-TB
notifications retain zero execution credit.

## Qualification

The versioned caller, source derivation, complete-image builder, reader and
runner are:

- `tests/fixtures/x86_owner_terminal_restore_v5.S`
- `tools/x86_owner_terminal_restore_source_v5.py`
- `tools/x86_owner_terminal_restore_build_v5.py`
- `tools/x86_owner_terminal_restore_evidence_v5.py`
- `tests/test_x86_owner_terminal_restore_qemu_v5.py`
- `tests/test_x86_owner_terminal_restore_evidence_v5.py`

The source derivation inverses its two exact edited spans and recovers the
entire frozen v4 caller byte for byte. All new storage follows the old
allocations. Reader controls exercise wrong public pointers, private-bank
and stack changes, all restored GPRs at full width, live IF/control-state
changes, wrong flags and IDTR, unexpected old returns, missing actual
records, stopped notifications, every native write word, mutations outside
the write set, and complete frame/source binding. These controls are
synthetic and add no guest executions.

The actual runner requires fresh PC and Q35 boots with the existing signed
QEMU capsule and exact `-icount shift=3,align=off,sleep=off` profile. It retains
failed launches and all raw evidence, then performs saved replay. A passing
pair earns two new native terminal restore handoffs and retains the earlier
16 genuine hardware IRQs, eight actual SIDT instructions, two source
quiesces, two native route detachments and two healthy lease releases.
Compile-only builds and archive checks do not earn execution credit.

Example with existing qualified prerequisites:

```sh
python3 tests/test_x86_owner_terminal_restore_qemu_v5.py \
  --owner-report /absolute/owner-native/report.json \
  --rf-compiler-dir /absolute/kernel-rf-compiler \
  --idtr-report /absolute/terminal-native-idtr-v4/report.json \
  --qemu-report /absolute/qualified-qemu/report.json \
  --output /absolute/new-terminal-v5-output
python3 tests/test_x86_owner_terminal_restore_qemu_v5.py \
  --verify-report /absolute/new-terminal-v5-output/report.json
```

Production adoption, SMP, preemptible multi-owner operation, storage
reclamation and complete Linux acceptance remain HOLD. The caller still
marshals the frame pointer and reserves ordinary call space on its old
stack; the qualified HIA provider owns the cross-allocation restoration and
IRET transition.
