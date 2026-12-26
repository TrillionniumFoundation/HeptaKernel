# Native lease transitions around the RF callback

The transition guest extends the [retained-stack jobs](x86-owner-reuse-v1.md)
with five HIA exports. It keeps the original HIA registration, frame
predicate, owner mutation, EOI and IRET providers. The opt-in caller still
supplies fixed linked labels and arguments, saves the callback registers
and owns the permanent quarantine path.

| Function | Work in HIA | Successful result |
| --- | --- | --- |
| IRQ route | Verify IF and DF clear, saved xAPIC MSR, BSP ID, periodic unmasked timer vector 0x51, in-service bit, four guards, free latch, held token, epoch and phase | 1 for acquisition or 3 for deferred observation |
| IRQ enter | Verify the full native acquisition or observation result, generation and interrupt count. Claim the first held latch, enter phase 2 and publish the next count and prior generation | Incremented IRQ count |
| Capture commit | Verify the frame predicate, generation, count and phase 2. Advance the capture count and replace the diagnostic slot address | Address of the other task's frame cell |
| IRQ return | Verify EOI success, cleared vector ISR bit, xAPIC configuration, held token, phase and both copies of the selected frame address | Selected raw frame |
| Release close | Verify native release result and free epoch, held token, completion phase and detached callback and cells. Clear the latch and finish the phase | 4, 6 or 8 |

The HIA code rejects a full-width interrupt-count wrap. Capture receives
the actual frame predicate result. The original owner still performs
the selection and mutation. Release closure executes after each real
off-stack lease release, including both fresh jobs. Stale replay must
fail before closure is attempted.

All state is stable, aligned, mapped and writable on a single BSP. These
ordered operations provide no multiword atomicity against concurrent
writers. An unexpected late mismatch can leave partial state in permanent
quarantine. The guest never deallocates a task stack. It adds no default
runtime, user-mode scheduling, NMI, DMA, SMP or hardware timing guarantee.

## Reproduction

Use the [observer prerequisites](x86-owner-deferred-observe-v1.md). Each
new build needs its own output directory.

~~~sh
python3 tests/test_x86_owner_lease_transition.py \
  --compiler "$HIA_COMPILER" --output build/transition-host
python3 tests/test_x86_owner_lease_transition_qemu.py \
  --compiler "$HIA_COMPILER" --qemu "$QEMU" --output build/transition-irq
python3 tests/test_x86_owner_lease_transition_qemu.py \
  --verify --qemu "$QEMU" --output build/transition-irq
python3 tests/test_x86_owner_lease_transition_controls.py --output build/transition-irq
python3 tests/test_x86_owner_composed_stack.py build/transition-irq
~~~

The guarded host test executes only the three data functions. It compared
whole pages on 15 accepts and 12,111 refusals. The real MSR and APIC reads
execute in the guest. The full ELF32 SHA-256 was
`8dde7274ef8c0ab773e72a4a90961acdfeb0cc75d9b8dd7c4d53c4497e507188`.

| Board | IRQs | Later IRQ recaptures | New IRQ calls | Closures | Fresh jobs |
| --- | ---: | ---: | ---: | ---: | ---: |
| PC | 9 | 8 | 36 | 3 | 2 |
| Q35 | 9 | 8 | 36 | 3 | 2 |

The original IRQ and release boundaries remain in the trace. The reader
checks the new calls and returns at their exact positions, including full
arguments and return values, stack addresses and IRQ callee-save registers.
Both saved replays passed and 102 altered records per board were rejected.
See the [linked stack bounds](x86-owner-composed-stack.md) for both ELF
images. The five new calls leave the ordinary IRQ peak at 9,824 bytes.
