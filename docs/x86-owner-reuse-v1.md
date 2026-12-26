# Fresh HIA work on two retained owner stacks

This opt-in extension starts after [terminal retirement](x86-owner-terminal-retire-v1.md).
The same permanent registration and two permanently allocated stacks support
new accounting jobs. The timer remains stopped, IF stays clear and the IRQ
dispatch slot remains detached. Neither interrupted task runs again.

1. The control stack receives release result 4. The old token 3 is supplied
   again to the original HIA lease routine. A nonzero replay result causes
   permanent quarantine.
2. The same routine acquires token 5 from free epoch 4. The new HIA prepare
   gate verifies the epoch, stack top, phase, empty task slots, disabled
   callback, failure latch and original 20-word synthetic resume record.
   It claims the held latch and replaces the RIP, RSP, RDI and RSI in that
   record with the job entry, reserved stack, slot address and held token.
   The original HIA restore then performs an IRET into the new job.
3. The first job starts at task0 stack top minus 160. The last real IRQ
   frame remains above the new stack pointer. The original current-frame
   validator checks the retained capture. The new HIA account function
   requires that validation, the live epoch and held token, the exact stack
   pointer, the running phase and nonzero progress. It saves the 64-bit
   progress once in task0_last_progress and advances the phase.
4. The caller jumps back to the control stack, checks APIC quiet again and
   submits token 5 for release. Only result 6 continues. Job two repeats the
   sequence with token 7, the prior launch record and the second stack.
   After release to epoch 8 the guest halts on the boot stack in phase 10.

All memory must be writable, mapped and stable. Only the pinned caller
supplies the trusted code labels, control stack, entry stack, validation
result and lease ordering. The individual compare-and-exchanges form a
single-BSP sequence. A late failure may leave partial state, so the caller
quarantines it permanently. This covers two fixed jobs. Arbitrary targets,
rearming preemption, allocator reuse, SMP, NMI, SMI and DMA remain open.

## Reproduction

Use the [observer prerequisites](x86-owner-deferred-observe-v1.md) and
new output folders for each build.

~~~sh
python3 tests/test_x86_owner_reuse.py \
  --compiler "$HIA_COMPILER" --output build/reuse-host
python3 tests/test_x86_owner_reuse_qemu.py \
  --compiler "$HIA_COMPILER" --qemu "$QEMU" --output build/reuse-irq
python3 tests/test_x86_owner_reuse_qemu.py \
  --verify --qemu "$QEMU" --output build/reuse-irq
python3 tests/test_x86_owner_reuse_controls.py --output build/reuse-irq
python3 tests/test_x86_owner_composed_stack.py build/reuse-irq
~~~

The guarded-page host test compared every byte after each native call.
Both preparations and both accounting operations passed. It rejected
4,292 inputs including all one-bit changes to the prior launch record,
stale phases, wrong epochs and replayed results. The host
simulates lease transitions and performs no privileged operations.

The complete ELF32 image SHA-256 was
`da795c30dd0e68302b4cdd3960776ac13b0ec6b38b4b443b8a58ceb0a4636965`.
The guest test reads the IRQ and terminal chain, the next 38 CPU trace
records, both physical dumps and the QMP wire messages for each board.

| Board | IRQs | Later recaptures | Stale refusals | Fresh IRETs | Free epochs |
| --- | ---: | ---: | ---: | ---: | --- |
| PC | 9 | 8 | 1 | 2 | 4, 6, 8 |
| Q35 | 9 | 8 | 1 | 2 | 4, 6, 8 |

Both saved replays passed. The last two hardware frames were byte-identical
to the final captures. Each saved counter equaled the corresponding actual
progress. Altering the copied CPU records or physical bytes was rejected
in 92 cases per board. The [linked stack analysis](x86-owner-composed-stack.md)
bounds preparation at 6,048 bytes and job execution including the retained
frame at 4,832 bytes.

In an earlier Q35 boot the first frozen PIT calibration window measured
3,062,007 against a maximum of 2,989,538 and refused before IRQ admission.
The test retains failures locally and uses the original threshold. These
observations establish no timing guarantee or whole-kernel acceptance.
