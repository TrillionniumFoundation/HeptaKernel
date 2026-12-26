# IRQ selection and EOI result publication in HIA

This opt-in [frame contract guest](x86-owner-frame-contract-v1.md) moves
the remaining assembly stores of the raw lease selection and EOI result
into native HIA gates. The original current-frame check, mutating lease
selector and APIC EOI provider all remain in the linked guest.

## Publication order

The first gate runs immediately after lease selection. It accepts the
captured raw pointer, full-width native result and linked owner cells.
The epoch must still be held at 3. Prior generation, capture count, IRQ
count, entry phase and previously accepted EOIs must agree. The first
transition expects result 3 and an empty saved frame. Later transitions
expect the previously restored frame in both words.

The gate records the raw selector return in both diagnostic fields by
compare-and-exchange. This preserves a returned zero after a partial
mutation. It approves the next frame only when the active generation
advanced and the pointer is the expected opposite task. The existing
publication provider then checks the fields, advances counters and marks
the switch pending.

The second gate runs after the APIC EOI provider. It requires the pending
lease, selected frame, active generation and publication counters to
agree. It records the full EOI status. A nonzero status is passed through
and leaves the accepted count unchanged. On zero a compare-and-exchange
advances the accepted count once. A stale or repeated call returns all
ones. The existing post-EOI provider still verifies the interrupt state
and lease before returning a frame to IRET. A failed transition can
therefore have diagnostic effects without authorizing a restore.

## Verification

Use the [locked compilers](x86-owner-pmm-job-v1.md), Ubuntu GNU binutils
2.42 and QEMU 10.0.13.

~~~sh
python3 tests/test_x86_owner_irq_result.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --output build/result-host
python3 tests/test_x86_owner_irq_result_qemu.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/result-irq --icount
python3 tests/test_x86_owner_irq_result_qemu.py \
  --verify --qemu "$QEMU" --output build/result-irq --icount
python3 tests/test_x86_owner_irq_result_controls.py --output build/result-irq
python3 tests/test_x86_owner_composed_stack.py build/result-irq
~~~

Guarded host cases accepted 12 calls and refused 588, including 48
diagnostic updates on failed results. They cover stale generations, raw
zero, changed frame, stale status, nonzero EOI and duplicate receipt.

PC and Q35 launches and replays used ELF32 SHA-256
`cad6d8c04472f9dbbcfe75c9516f70cc41ffcc36243f4144aa49681319f287b1`.
Per board nine hardware IRQs produced nine approved selections and nine
accepted EOIs. Evidence controls rejected 183 changes per board. The prior
frame-contract guest replayed successfully after parameterizing its binding.

The [stack proof](x86-owner-composed-stack.md) rejected 28 changed inputs.
The new calls use 3,392 and 3,008 bytes. The IRQ and diagnostic paths
retain 6,560 and 6,544 bytes of slack. The experiment still assumes a
single BSP, stable linked addresses, no concurrent mutation or DMA and
no nested IRQ or asynchronous exception. It does not reclaim either
retained task stack.
