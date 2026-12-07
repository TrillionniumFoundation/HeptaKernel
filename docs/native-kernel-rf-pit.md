# Actual PIC/PIT IRQ0 through the native RF entry

The external-IRQ component now executes the existing RF-preserving HIA raw
entry on an actual PIC/PIT interrupt. The IDT vector 0x20 names the native
entry directly. Native HIA captures the fifteen GPRs, calls the new HIA
dispatcher, validates the returned frame and performs `IRETQ`. No assembly
IRQ capture or interrupt-return adapter participates in this path.

The selected guest uses the unchanged native PIC initializer, PIT mode-0 arm
function and IDT activation function. The independent fixture retains the
32-bit/long-mode bootstrap, page tables and GDT, IDT construction, GS descriptor
installation, task loop and final diagnostic exception capture. This is a
single-BSP, owned supervisor-stack integration, not general SMP scheduling,
CPL3 IRQ capture or complete Linux compatibility.

## Native callback

`src/x86_pic_irq0_dispatch.hepta` is ordinary typed kernel-profile HIA. It
receives the original frame address in RDI and returns that address in RAX.
It compiles with the existing qualified RF compiler; the compiler overlay
and all compiler locks remain unchanged.

The callback reads actual RFLAGS and GS_BASE. It requires IF=0 and admits
only aligned lower-half descriptor/frame ranges whose complete extents do not
overlap. The descriptor owns 1,344 bytes: a 64-byte header followed by eight
160-byte frame records. The caller supplies the mapped, exclusive storage.
Geometry checks cannot establish physical mapping or exclusive ownership.

| Descriptor offset | Content |
| --- | --- |
| 0 | Native callback address used by the raw entry |
| 8 | Requested IRQ count, 1 through 8 |
| 16 | Published count, strictly less than the requested count at admission |
| 24 | Reserved, preserved |
| 32 | PIT mode-0 divisor, 1 through 65,535 |
| 40 | Latest master PIC ISR before acknowledgement |
| 48 | Latest master PIC ISR after acknowledgement |
| 56 | Reserved, preserved |
| 64 | Eight complete integer-frame records |

The quota, count and divisor are checked as full 64-bit values before the
first log write. All record offsets therefore fit in the owned extent.
The native callback selects and reads the real master PIC ISR and requires
IRQ0 to be in service. It copies all 160 bytes of the supplied frame through
typed native loads/stores, sends the IRQ0-specific EOI and checks that the ISR
bit cleared. Only then does it publish the incremented count. It programs
the next PIT mode-0 interval when additional interrupts are required.

The callback never writes the supplied capture frame. Input refusal returns
zero; the raw native entry then reaches its exact null-selected-frame guard.
A bad acknowledgement can leave a copied but unpublished record and an active
PIC ISR bit. It does not publish a count or resume the interrupted task.
The caller must keep the CPU, controller, descriptor and stack exclusively
owned with maskable interrupts disabled throughout this callback. NMI,
concurrent controller access and failure recovery are outside this contract.

## Independent CPU and device evidence

`tests/test_x86_kernel_rf_pit.py` runs the same images on PC and Q35 using the
qualified QEMU 10.0.13 environment. Virtual instruction-count timing selects
the test envelope; it does not establish physical timing performance.
No synthetic hardware frame is supplied to a positive entry.

The final campaign contains 36 executions:

| Cases on each machine | Checked result |
| --- | --- |
| 1, 3 and 8 IRQs; divisors 256, 32,768 and 65,535 | Actual external IRQ delivery, exact published count, full GPR/CPU-frame agreement and native return |
| Software `INT 0x20` | No PIC ISR ownership; refusal without log or count publication |
| Eight malformed quota/count/divisor configurations | Exact native refusal and unchanged descriptor/log state |
| HIA source acknowledging IRQ1 instead of IRQ0 | ISR remains active; exact native refusal before count publication |
| HIA source omitting rearm | Exactly one acknowledged interrupt followed by the independent bounded loop-expiry exception |
| HIA source copying zeroes | Real task execution completes; independent CPU-frame comparison detects the incorrect logged frames |
| Original kernel-profile entry | Actual saved RF reaches the original exact RFLAGS refusal before dispatch |

Every actual interrupt is matched to QEMU's `Servicing hardware INT=0x20`
record and full CPU register dump. For successful native callbacks, the 160-byte
log record must match all fifteen GPRs, RIP, CS, flags, RSP and SS. The final
independent exception additionally confirms that all task GPR canaries and
the original task stack survived the native return. Unused records, descriptor
fields and both external guard regions must retain their original bytes.

The old-profile control uses the exact preserved old native object identity
from the RF compiler qualification. Its saved frame differs from the original
allowed flag mask only by RF, and the observed exception must occur at the
first old RFLAGS guard. The compiler lock is not relaxed to make it pass.

The missing-rearm control is accepted only after an actual bounded-loop
expiry at its exact diagnostic RIP, with one acknowledged IRQ, one recorded
frame, no active PIC ISR and intact task registers. A QEMU timeout or unrelated
exception is a failure. The seven profile/type/effect refusals are checked
separately. Each source and controlled variant is compiled twice with an empty
PATH and the resulting object bytes must be identical.

## Reproduction and retained originals

With the separate RF compiler directory reproduced or checked against
`compatibility/hia-kernel-rf-toolchain-lock.json`:

```sh
make test-x86-kernel-rf-pit \
  PYTHON=python3 \
  QEMU=/absolute/path/to/qemu-system-x86_64 \
  HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/path/to/kernel-rf-compiler \
  NATIVE_KERNEL_RF_PIT_OUTPUT=build/native-kernel-rf-pit
```

`validation/native-kernel-rf-pit-20261206/` retains the report, exact inputs,
native object bytes, final ELF and Multiboot images, binary frame receipts,
QEMU interrupt traces and process results. The source/object/image bindings
are checked before execution and the sources, compiler and objects are
checked again before the final PASS. Earlier development runs, including the
corrected software-INT observer's next-instruction RIP distinction, are
retained separately from the final campaign.

This closes the actual external PIC/PIT delivery gap for the stated
RF-preserving CPL0 contract. Initial capture-stack ownership, arbitrary IRQ
sources, device DMA/IRQ composition, nested fault recovery, FPU/SIMD and FS/GS
task state, CPL3 preemption and whole-Linux acceptance remain open.
