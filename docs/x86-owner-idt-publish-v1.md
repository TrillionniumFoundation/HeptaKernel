# Native HIA IDT and GS setup for the owner guest

The [temporary-stack guest](x86-owner-live-stack-v1.md) can now construct
both interrupt gates, check all 256 IDT entries, load IDTR and publish
the BSP's GS callback descriptor using HIA providers. The previous
profiles and default boot remain available.

## Gate layout and publication

The reference is Linux v7.3.4 at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The
[gate structure](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/desc_defs.h),
[offset packing](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/desc.h)
and [interrupt gate definitions](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/idt.c)
specify the ordinary x86-64 IDT format. These gates use DPL zero,
the current stack and an interrupt gate type of 14.

The builder specializes the existing `x86_idt_gate.hepta` selector from
0x08 to the owner's GDT selector 0x18. The encoder checks both empty
entries and writes vectors 0x51 and 6 with linked native IRQ and diagnostic
invalid-opcode targets. The publication provider reads live flags and
GS base. It requires IF and DF clear, initial null GS, valid linked
address ordering, two successful reply records and exactly those two
descriptors. It checks every other table word for zero, then publishes
the callback and a 16-byte-aligned IDTR record. The descriptor contains
limit 4095 and the table address, followed by six zero bytes.

The unchanged `x86_idt_activate.hepta` executes LIDT. The final HIA gate
checks its return, flags, callback, descriptor and old GS before WRMSR.
It reads back MSR 0xc0000101 and returns the new callback slot. On a
late refusal the caller halts. Earlier stores or a loaded IDTR may persist.
The caller still provides linked addresses and checks the native results.

## Verification

Use the [locked compilers](x86-owner-pmm-job-v1.md), Ubuntu GNU binutils
2.42 and QEMU 10.0.13.

~~~sh
python3 tests/test_x86_owner_idt_publish.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --output build/idt-host
python3 tests/test_x86_owner_idt_publish_qemu.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/idt-irq --icount
python3 tests/test_x86_owner_idt_publish_qemu.py \
  --verify --qemu "$QEMU" --output build/idt-irq --icount
python3 tests/test_x86_owner_idt_publish_controls.py --output build/idt-irq
python3 tests/test_x86_owner_composed_stack.py build/idt-irq
~~~

Three guarded host calls succeeded and 1,584 refused. This includes
mutations of all 512 IDT words at bit positions 0, 32 and 63. The host
exercises the memory gates with supplied flags and GS. Only the guest
runs the privileged publication path.

Both PC and Q35 launches and saved replays used ELF32 SHA-256
`4c5f2247fc2e5f26808dac00ef599723b91b87beb3c23d70f6cf6390098914bf`.
Ten boot records bind the five call arguments, returns, actual stacks,
CPU control state and exact IDTR and GS changes before the first owner
context. Each board produced nine real IRQ publications and two
temporary-stack returns. Both complete physical IDTs matched. The
controls rejected 109 mutations per board and the
[stack checker](x86-owner-composed-stack.md) rejected 24 changed inputs.
The initial stack still peaks at 7,520 of 8,192 bytes.

Only the 0x51 interrupt was exercised. The invalid-opcode descriptor
was installed and checked without injecting a fault. This profile
assumes one BSP, the linked low-memory image, stable writable table RAM
and no competing writer, DMA or asynchronous fault during installation.
The remaining 254 gates stay empty.
