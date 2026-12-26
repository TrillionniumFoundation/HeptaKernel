# Native owner frame contract selection

The [APIC guest](x86-owner-apic-prepare-v1.md) can now select the active
frame contract in HIA before every current-frame check. Two records in
the immutable image bind each stack top, loop entry, exclusive loop end
and task number. The stack checker matches all eight words to the linked
symbols of both ELF images. The physical dump binds those same bytes to
the running guest.

## Selection and trust boundary

The IRQ gate derives the task from the full-width generation returned by
the entry transition. It requires that the generation, prior interrupt,
capture and interrupt counters agree. The registration must still have
both expected stack tops and the held owner must be in phase 2, epoch 3,
with dispatch attached. The actual hardware frame must be exactly 160
bytes below the expected stack top.

The post-retirement gate instead requires token 5 or 7, its corresponding
job phase and original raw frame, both cells empty and the IRQ callback
detached. Both gates reject a recorded failure. The zero result enters
quarantine. Success returns the selected record address.

The linked caller supplies a constant table address and loads the four
words from the selected record. The HIA gates check the table's position
and alignment within the page before the initial page tables. They rely
on the linked caller for its exact identity. The original current-frame
provider still checks the captured frame and its contents. Neither
selector writes the frame or dereferences the candidate pointer.

## Verification

Use the [locked compilers](x86-owner-pmm-job-v1.md), Ubuntu GNU binutils
2.42 and QEMU 10.0.13.

~~~sh
python3 tests/test_x86_owner_frame_contract.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --output build/contract-host
python3 tests/test_x86_owner_frame_contract_qemu.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/contract-irq --icount
python3 tests/test_x86_owner_frame_contract_qemu.py \
  --verify --qemu "$QEMU" --output build/contract-irq --icount
python3 tests/test_x86_owner_frame_contract_controls.py --output build/contract-irq
python3 tests/test_x86_owner_composed_stack.py build/contract-irq
~~~

The guarded host checks accepted nine cases and rejected 406. They include
generations crossing both the 32-bit and signed 64-bit boundaries, altered
stack and record addresses, stale state and detached IRQs.

PC and Q35 launches and saved replays used ELF32 SHA-256
`1a9ad0167e031d85c6db17b31f3af981a6c56190736d468a326a4c74f692ab12`.
Each checked nine IRQ selections and two fresh-job selections with the
subsequent current-frame arguments and result. The copied evidence
controls rejected 118 altered inputs per board. The prior APIC guest
also replayed successfully after the optional job checks were added.

The [stack proof](x86-owner-composed-stack.md) rejected 27 altered
inputs. The selector bounds including call return addresses are 3,616
and 3,472 bytes. Ordinary IRQs leave 6,560 bytes, the diagnostic path
leaves 6,544 and the retained work path leaves 5,680. This remains a
finite two-task BSP guest with stable linked memory, a fixed 160-byte
raw frame and no nested IRQ, NMI, SMP writer or DMA interference.
