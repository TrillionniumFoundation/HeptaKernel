# Tagged RF owner quarantine

When the owner rejects work, the shared assembly tail disables interrupts
and passes the entry stack pointer to HIA. The native gate reads live RFLAGS,
identifies one of five admitted stack positions and records the old phase,
stack address and source tag before committing phase 4. It uses the existing
registration layout. The two extra 64-bit words occupy padding immediately
after the EOI count. No stack switch, release or attempt to retry partially
mutated state occurs on this path.

A gate refusal also ends at HLT. This prevents an unexpected stack or stale
record from being mistaken for a successful recovery. The HIA compare and
exchange sequence relies on the existing single BSP, disabled interrupts,
stable mapped storage and a single writer. It does not provide an atomic
multiword transaction for concurrent writers. The original task stacks stay
allocated in every case.

## Reproduction

Use the compiler, core and QEMU pins from the [IRQ result composition](x86-owner-irq-result-v1.md)
and GNU binutils 2.42. Use a fresh output directory for the first command.

~~~sh
python3 tests/test_x86_owner_quarantine_qemu.py --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/quarantine-irq
python3 tests/test_x86_owner_quarantine_qemu.py --qemu "$QEMU" --output build/quarantine-irq --verify
python3 tests/test_x86_owner_quarantine.py --output build/quarantine-irq
python3 tests/test_x86_owner_quarantine_controls.py --output build/quarantine-irq
python3 tests/test_x86_owner_composed_stack.py build/quarantine-irq build/quarantine-irq/{selection,eoi,recapture,release,job0,job1}
~~~

Each normal or refusal image has its own linked text and caller object
digest. Every refusal image changes one argument in its own caller while
retaining the same HIA objects. The normal binary has no fault switch.
The EOI case substitutes status 9 after successful hardware acknowledgement.
It exercises the failed-status path without claiming a physical APIC failure.

## Fresh observations

The PC and Q35 guests used the instruction-count clock at shift 4. Both normal
boots delivered nine vector 0x51 interrupts and released epochs 4, 6 and 8.
Their refusal fields remained zero. Each board also booted all six separate
refusal images. The table gives results per board.

| Refused argument | Stack source | Tag | Old phase | Held epoch | Hardware IRQs | Accepted EOIs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Zero frame after selection | Task 0 IRQ | 2 | 2 | 3 | 1 | 0 |
| Failed EOI status | Task 0 IRQ | 2 | 3 | 3 | 1 | 0 |
| Null second capture | Task 1 IRQ | 3 | 3 | 3 | 2 | 1 |
| Stale terminal release | Control | 1 | 5 | 3 | 9 | 9 |
| Zero job token | Task 0 job | 4 | 7 | 5 | 9 | 9 |
| Previous job token | Task 1 job | 5 | 9 | 7 | 9 | 9 |

The second capture stops before the second generation can be entered. The
second job case completes the first job including its temporary stack
and two page releases before the fault. Every refusal retained the held
epoch and ended at the exact post-HLT address with the tag in RAX. Traces
bind the hardware events, injected argument, return, HIA call and final
RSP. QMP binds the stopped CPU and three physical memory dumps.

Guarded host calls admitted 55 combinations and refused 1,625. They checked
the entire mapping, including adjacent data, with IF or DF set, a missing
reserved flags bit, stale records, phase 4, duplicate attempts, invalid
addresses and offsets near each valid stack position. The replay verifier
rejected 28 changed copies per refusal case per board, 336 in total.
The [stack analysis](x86-owner-composed-stack.md) rejected another 203
modified inputs across these seven binaries. This isolated boot profile
leaves the default runtime unchanged. SMP, NMI reentry, general recovery
and live stack reclamation remain open.
