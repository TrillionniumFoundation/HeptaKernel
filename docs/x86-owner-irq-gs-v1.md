# GS-based IRQ context recovery in HIA

The x86-64 RF interrupt bridge now receives the raw frame in RDI and passes
it straight to HIA. It reserves the existing 24 bytes, calls HIA, checks
for a null return and either returns to RF or enters quarantine. All four
previous context setup instructions have been removed.

The [x86-64 per-CPU header in the pinned Linux reference](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/percpu.h)
selects GS as the per-CPU segment. This guest uses the GS base already set
during [IDT publication](x86-owner-idt-publish-v1.md) for a single BSP.
It has a fixed address layout and no user-mode GS switching, general
per-CPU allocator or CPU hotplug.

## Ordering and memory

1. The HIA wrapper reads RFLAGS and IA32_GS_BASE. Its arithmetic gate
   requires IF and DF clear, the fixed flags bit set, a bounded aligned
   owner and an exact match between the raw pointer and either of the two
   admitted stack positions. There are no memory reads in this gate.
2. With the owner recovered, the wrapper checks the callback address
   range and alignment. It then reads the saved xAPIC MSR from the
   independent control-stack boundary. The original HIA dispatch still
   verifies the live APIC state before entering the lease.
3. The contract table starts on the last page before the initial page
   tables. The wrapper derives it using the fixed 69,976-byte distance
   from the owner. The guest-specific linker script page-aligns the
   read-only section. The checker binds caller symbols, both descriptor
   records, the loaded image and the offset. A development image that
   aligned only the assembly table was refused by the GDT symbol check.
4. The [existing composed HIA driver](x86-owner-irq-dispatch-v1.md)
   executes all owner transitions and returns the chosen frame. The RF
   provider and independent terminal and fresh-work paths remain intact.

The 53-function module uses the original kernel-tlb compiler. Its first
51 private functions are the composed driver. A development comparison
verified that their first 0x2103f bytes matched the original private text.
The complete provider and linked images are pinned. The [stack proof](x86-owner-composed-stack.md)
charges 13,376 bytes per ordinary IRQ and 13,392 including diagnostic
alignment. That leaves 3,008 and 2,992 bytes respectively.

## Reproduction

Use the [locked compilers](x86-owner-pmm-job-v1.md), GNU binutils 2.42
and QEMU 10.0.13. The command uses instruction-count shift 4.

~~~sh
python3 tests/test_x86_owner_irq_gs_qemu.py --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/gs-irq
python3 tests/test_x86_owner_irq_gs_qemu.py --qemu "$QEMU" --output build/gs-irq --verify
python3 tests/test_x86_owner_irq_gs.py --output build/gs-irq
python3 tests/test_x86_owner_irq_gs_controls.py --output build/gs-irq
python3 tests/test_x86_owner_composed_stack.py build/gs-irq
~~~

Both PC and Q35 booted ELF32 SHA-256
`9653a6abe2bb3fcfa807eeb22446f777bb11d2be6f9856a23f3fe9c306450aa6`.
Each machine completed nine IRQs, 198 checked private returns, nine EOIs,
three lease closures and two temporary-stack releases. The final epoch
was 8. Saved evidence replayed identically. The direct-dispatch normal
and seven refusal profiles also replayed identically on both machines.

The host invoked only the arithmetic gate. It checked all offsets from
zero through 33,112 at the lowest and highest admitted pages and at the
linked owner, all single-bit changes to both pointers, IF and DF, and
out-of-range addresses. It accepted 24 inputs and rejected 100,149.
Changed register traces were refused in 89 cases per board. The default
runtime and the lifetime of the original task stacks remain unchanged.

## Three refused hardware paths

~~~sh
python3 tests/test_x86_owner_irq_gs_refusals.py --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/gs-refusals
python3 tests/test_x86_owner_irq_gs_refusals.py --qemu "$QEMU" --output build/gs-refusals --verify
python3 tests/test_x86_owner_composed_stack.py build/gs-refusals/{misaligned,peer,second}
~~~

Three separate bridges each change only the incoming pointer. All use the
same GS provider, RF save path and quarantine gate. The reader compares the
actual hardware frame with the physical bytes at the original address and
checks the altered argument independently.

| Case | Stop point | Hardware IRQs | Held token | Accepted EOIs |
| --- | --- | ---: | ---: | ---: |
| Eight-byte offset | GS frame check | 1 | 0 | 0 |
| Other task's exact frame | Generation-specific contract | 1 | 3 | 0 |
| Sixteen-byte offset on second IRQ | GS frame check | 2 | 3 | 1 |

The peer case satisfies the arithmetic frame geometry. The generation
contract detects the wrong task before capture is committed. The second
IRQ case preserves the first completed dispatch and first saved frame.
All six PC and Q35 boots and replays reached the exact tagged halt with
the appropriate held or free epoch. The stack proof rejected 72 altered
inputs across these images.
