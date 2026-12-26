# HIA decisions for retained work

The [GS-derived IRQ profile](x86-owner-irq-gs-v1.md) runs through nine
timer interrupts and retires the original pair of tasks on the independent
control stack. This profile also moves the next-work decision, acquisition,
frame preparation, retained entry and progress accounting into HIA.

## Transition rules

The next-work function reads RFLAGS and IA32_GS_BASE, checks the owner
using the same bounded address predicate as the IRQ wrapper and then
observes fourteen words. Both saved-frame cells and the GS callback must be
detached, both tasks must have departed once and the lease latch and three
refusal fields must be clear. The other words select the following transitions.

| Free epoch | Lease phase | PMM, register and live phases | Action |
| ---: | ---: | ---: | --- |
| 4 | 6 | 0 | Claim 5 and prepare the first retained stack |
| 6 | 8 | 4 | Claim 7 and prepare the second retained stack |
| 8 | 10 | 8 | Return the idle value without another claim |

The linked bridge supplies the previous terminal IP and the new job IP.
HIA derives both stack addresses and selects the previous resume record
to check before publication. The assembly boundary accepts the idle value
or the exact resume-frame pointer. Any other return goes to quarantine.
The original RF provider performs the IRET.

Entry supplies the incoming owner, token and actual RSP. The HIA function
selects the read-only contract, reads its four fields and checks the
retained frame before accounting. The caller still orchestrates the
allocator, temporary stack switch and off-stack release. Both original
task stacks remain allocated. The fixed two-job sequence assumes a single
BSP, stable mapped memory, IF clear and no concurrent writers.

The 60-function object contains the previous 53 private functions, the
four [retained job functions](../src/x86_owner_reuse_v1.hepta) and
three new functions. The build pins their composed source and compiler
output. It drops the separate reuse provider. The [stack proof](x86-owner-composed-stack.md)
binds 19 objects and 226 caller relocations. The control call uses 7,392
of 8,192 bytes. The retained entry call uses 5,616 bytes. The task peak
including the saved frame stays at 10,704 of 16,384 bytes.

## Reproduction

Use the [pinned compilers](x86-owner-pmm-job-v1.md), GNU binutils 2.42 and
QEMU 10.0.13 with the harness's instruction-count shift of 4.

~~~sh
python3 tests/test_x86_owner_retained_dispatch_qemu.py --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/retained-irq
python3 tests/test_x86_owner_retained_dispatch_qemu.py --qemu "$QEMU" --output build/retained-irq --verify
python3 tests/test_x86_owner_retained_dispatch.py --output build/retained-irq
python3 tests/test_x86_owner_retained_dispatch_controls.py --output build/retained-irq
python3 tests/test_x86_owner_composed_stack.py build/retained-irq
~~~

Both PC and Q35 booted and replayed ELF32 SHA-256
`ede595728b18b92713c7b6bdd1058cd62d582b31b01bde4e119b08a55e1ef678`.
Each replay checked 198 IRQ private results and 66 retained private results,
including the observed free epoch and all fourteen admission words on each
decision. Both jobs activated and returned from the temporary stack. Four
page releases completed and the final idle return was 8. The prior GS
profile also replayed on both boards.

The host exercised the readiness function on a guarded mapping. Twelve
accepted inputs and 3,309 refusals left the complete mapping unchanged.
The stack controls rejected 23 changed inputs. The trace controls rejected
172 changed register observations per board.

## Refused retained transitions

~~~sh
python3 tests/test_x86_owner_retained_dispatch_refusals.py --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/retained-refusals
python3 tests/test_x86_owner_retained_dispatch_refusals.py --qemu "$QEMU" --output build/retained-refusals --verify
python3 tests/test_x86_owner_composed_stack.py build/retained-refusals/{epoch4,epoch6,epoch8,oldip,job0,job1}
~~~

All six variants use the normal HIA object. The bridge changes one argument
before a public call. Both PC and Q35 completed the nine hardware timer IRQs
and nine accepted EOIs before each failure. The verifier replays all earlier
completed jobs, checks the failing call's arguments and private return slots
and binds the halt tag to the exact stack and physical refusal record.

| Mode | Changed argument | Quarantine tag | Prior phase | Epoch | Latch | Completed jobs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| epoch4 | Request 6 at 4 | 1 | 6 | 4 | 0 | 0 |
| epoch6 | Request 4 at 6 | 1 | 8 | 6 | 0 | 1 |
| epoch8 | Mask final 8 to 0 | 1 | 10 | 8 | 0 | 2 |
| oldip | Prior task IP plus one | 1 | 6 | 5 | 0 | 0 |
| job0 | First job RSP plus eight | 4 | 7 | 5 | 5 | 0 |
| job1 | Replay token 5 on the second stack | 5 | 9 | 7 | 7 | 1 |

In the oldip case the lease CAS has already advanced the epoch. The prior
resume record fails verification before the separate latch or launch frame
is published. The odd epoch stays reserved. Recovery from this fail-stop
requires a separate protocol. The other two post-acquisition refusals
retain both the odd epoch and matching latch. The normal boot, all twelve
refusal boots and the three prior GS refusal modes replayed successfully.
The six refusal images rejected 138 altered stack-proof inputs.
