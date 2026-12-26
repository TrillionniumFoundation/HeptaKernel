# One HIA owner for the RF timer IRQ

The linked dispatcher now makes one call from the x86-64 interrupt bridge
to HIA. The bridge passes the owner address, raw frame, saved APIC MSR and
immutable contract table. It reserves 24 bytes to preserve the existing
quarantine stack geometry. A zero return enters the tagged failure path.
A nonzero return reaches the original RF provider for final flag checks
and IRETQ.

The previous bridge had 13 distinct call sites and made routing decisions
between HIA gates. The new [dispatch function](../src/x86_owner_irq_dispatch_v1.hepta.in)
owns the complete sequence. On the first IRQ it acquires the free token.
On later IRQs it verifies actual recapture of the previously selected frame.
It enters the held lease, selects a contract, reads all four descriptor
words and runs the current-frame predicate. Only a successful capture
can reach mutation. It records the raw selection, publishes the handoff,
acknowledges the xAPIC interrupt, records the EOI result and checks for a
clear ISR before returning a frame.

## Compilation and scope

The kernel-tlb compiler supports local calls with the required privileged
and atomic effects. The [builder](../tools/build_x86_owner_irq_dispatch.py)
composes the function and descriptor reader with six existing HIA modules
and the existing PIT-reference EOI function. It checks input digests and
function inventories, remaps function references and applies the
[owner SSA and empty-line admission](native-x86-owner-current-frame-v1.md).
The normalizer verifies typed def-use and control flow and checks its inverse.

The resulting 51-function compiler input is 134,847 bytes with SHA-256
`9cf8c84c57a3caea710a33b5eeabd70bb79e7910c8ba79f97ce838dda2f22e0d`.
The pinned compiler produced the same native object twice under an empty
PATH. Six public wrappers remain for the IRQ, initialization, lease step,
retained-frame predicate, release closure and job contract. The assembly
bridge calls the IRQ wrapper. All IRQ policy calls use the private HIA
calling convention. The [stack proof](x86-owner-composed-stack.md) charges
the additional private call depth. It leaves 4,064 bytes on the ordinary
IRQ path and 4,048 with diagnostic alignment.

## Reproduction

Use the [locked toolchain](x86-owner-pmm-job-v1.md), GNU binutils 2.42
and QEMU 10.0.13. The normal campaign uses the instruction-count clock at
shift 4 and a new directory. Verification replays saved evidence.

~~~sh
python3 tests/test_x86_owner_irq_dispatch_qemu.py --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/dispatch-irq
python3 tests/test_x86_owner_irq_dispatch_qemu.py --qemu "$QEMU" --output build/dispatch-irq --verify
python3 tests/test_x86_owner_irq_dispatch_controls.py --output build/dispatch-irq
python3 tests/test_x86_owner_composed_stack.py build/dispatch-irq
~~~

PC and Q35 each booted ELF32 SHA-256
`3d781e561b7c42ecaa94fdcc4919417d40296e0f134492a93ec6ad39b76b02c9`.
Per board nine hardware interrupts gave nine dispatch returns, 162 private
returns, nine accepted EOIs and eight subsequent hardware recaptures.
The last return receives no further IRQ credit. The independent control
stack retired both tasks. The two fresh jobs completed with four page
releases and the final lease reached epoch 8.

The trace reader binds each private direct CALL target, the following
result load, the return stack, the result pointer in RDX and the value
in RAX. For unshared private entries it also checks the input and result
slot pointers and the last argument register. It does not infer every
private argument slot from the trace. The RF frame checks, actual hardware
event order, IDT, APIC, terminal release, fresh work, QMP protocol and
physical memory checks remain active. Negative controls rejected 619
altered traces on each board, including dropped and repeated returns.

The test guest remains opt-in and single-BSP. The two task stacks stay
reserved throughout. General scheduling, asynchronous exceptions,
multiprocessor ownership and default-runtime integration remain open.

## Refusals with the same HIA provider

~~~sh
python3 tests/test_x86_owner_irq_dispatch_refusals.py --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/dispatch-refusals
python3 tests/test_x86_owner_irq_dispatch_refusals.py --qemu "$QEMU" --output build/dispatch-refusals --verify
python3 tests/test_x86_owner_composed_stack.py build/dispatch-refusals/{msr,frame,table,recapture,release,job0,job1}
~~~

Seven independent caller images introduce one bad argument each. They all
use the same 20 provider objects and run on each of PC and Q35. All 14
boots and replays ended in [tagged quarantine](x86-owner-quarantine-v1.md)
without returning a refused frame or releasing an active stack. These
negative inputs are absent from the reference image.

| Argument | Refusing step | Prior phase | Epoch | Held token | IRQs | Accepted EOIs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Zero saved APIC MSR | Route | 1 | 2 | 0 | 1 | 0 |
| Raw frame plus eight | Contract | 2 | 3 | 3 | 1 | 0 |
| Descriptor table plus eight | Current-frame check | 2 | 3 | 3 | 1 | 0 |
| Second capture plus sixteen | Deferred observation | 3 | 3 | 3 | 2 | 1 |
| Stale release argument | Terminal release | 5 | 3 | 3 | 9 | 9 |
| Zero retained token | First job | 7 | 5 | 5 | 9 | 9 |
| Prior retained token | Second job | 9 | 7 | 7 | 9 | 9 |

The first case retains the free epoch before acquisition. The next two
enter the IRQ and leave the captured count at zero. The shifted descriptor
is still within the admitted read range. The verifier checks all four
shifted reads and the rejected predicate. For the second capture case a
single OR in the separate bridge leaves the first raw frame unchanged and
moves the second pointer by sixteen. The replay verifies the first complete
dispatch and the second authentic hardware capture before the refusal.
Each fault image rejected 24 changed proof inputs, 168 in total.
