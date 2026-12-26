# Native owner APIC and PIC preparation

The [IDT guest](x86-owner-idt-publish-v1.md) now has an opt-in path that
establishes IDT and GS before it touches the local timer. HIA snapshots
the initial hardware, masks both legacy PICs, programs the APIC and
closes the PIT channel 2 gate. The original independent calibration
windows and their acceptance thresholds remain unchanged.

## Hardware contract

The architectural reference is Linux v7.3.4 at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. See the
[APIC register definitions](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/apicdef.h),
[local timer setup](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/apic/apic.c)
and [8259 masking](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/i8259.c).

This BSP uses MMIO xAPIC at 0xfee00000. The entry gate requires MSR 27
equal to 0xfee00900, correct GS dispatch base, IF and DF clear, a masked
timer, zero initial and current counts and no pending or in-service
vector 0x51. The snapshot saves SVR, TPR, PIC mask bytes, timer LVT,
divide configuration and port 0x61. It requires empty destination words
and publishes the APIC MSR last.

The existing `x86_pic_mask_all.hepta` masks both PICs with readback.
HIA rechecks the BSP, dispatch, stopped timer and saved LVT before
configuring SVR 0x1ff, TPR 0, masked LVT 0x10051 and divide register 0.
It clears the low two port 0x61 bits and checks the register readbacks,
PIC masks, PIT gate, counts and vector state. A failure halts the guest.
Prior writes can persist. Hardware rollback and general-purpose routing
across APs, x2APIC or firmware variants remain outside this profile.

## Reproduction

Use the [locked compilers](x86-owner-pmm-job-v1.md), Ubuntu GNU binutils
2.42 and QEMU 10.0.13.

~~~sh
python3 tests/test_x86_owner_apic_prepare.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --output build/apic-host
python3 tests/test_x86_owner_apic_prepare_qemu.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/apic-irq --icount
python3 tests/test_x86_owner_apic_prepare_qemu.py \
  --verify --qemu "$QEMU" --output build/apic-irq --icount
python3 tests/test_x86_owner_apic_prepare_controls.py --output build/apic-irq
python3 tests/test_x86_owner_composed_stack.py build/apic-irq
~~~

The guarded host test supplies synthetic register snapshots and checks
the full destination mapping. Three snapshots passed and 378 invalid
cases refused. It leaves privileged I/O to the guest.

The PC and Q35 launches and replays used ELF32 SHA-256
`6e4ed73ffdf79f9722eada06c6c1f65da37919da917b7ea1283e2b38c509a7b3`.
Both observed six new call boundaries, the expected initial BIOS masks,
nine real IRQ publications, two temporary stack returns and three lease
closures. The initial port snapshot allows variable refresh and timer
output bits. The verifier checks the guest's own readback decisions and
saved words. It does not record each MMIO transaction independently.
The evidence controls rejected 67 altered inputs per board and 26 changed
[stack proof](x86-owner-composed-stack.md) inputs. Peak boot usage is
7,520 bytes, leaving 672 bytes. The ordinary and diagnostic IRQ bounds
remain 9,824 and 9,840 bytes on 16,384-byte stacks.
