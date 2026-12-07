# Native page-fault capture — unqualified implementation in progress

This independent profile authors raw CPL3 page-fault capture and return as
Core HIA lowering. It is a work-in-progress checkpoint: no compiler or guest
qualification is claimed until actual reports and originals are retained.
The existing SYSCALL, RF, user-frame and ordinary kernel profiles are unchanged.

## Bounded entry contract

The IDT14 interrupt gate targets the native zero-argument, zero-result
`x86.pagefault.dispatch_user()` export under
`hepta.hia.program.pagefault.v1`. It declares privilege, atomic, read, write
and trap effects. The gate must select a nonzero, separately owned IST.
This initial contract covers CPL3 to CPL0 with caller CS=0x18, SS=0, IF=0,
saved CS=0x43 and saved SS=0x3b. It is not a general exception dispatcher.

The TSS, IDT, GDT, IST and descriptor mappings must already be valid and
exclusively owned. The entire IST capture/callback stack must be writable,
mapped and sufficiently large, with a 16-byte-aligned top. A later pointer
guard cannot make a bad hardware-selected stack safe. Nested delivery on
the same IST would overwrite the old frame; nesting and mixed IRQ/NMI
delivery are outside this contract.

Hardware supplies the original page-fault error code followed by RIP, CS,
RFLAGS, RSP and SS. The entry first pushes all 15 non-RSP GPRs. It then reads
the actual CR2 into a saved scratch register and pushes that value before
any RDMSR or callback. The resulting 176-byte frame is:

| Offset | Captured value |
| --- | --- |
| 0 | Actual CR2 |
| 8..64 | R15, R14, R13, R12, R11, R10, R9, R8 |
| 72..120 | RBP, RDI, RSI, RDX, RCX, RBX, RAX |
| 128 | Original hardware error code |
| 136..168 | RIP, CS, RFLAGS, RSP, SS |

The original error code and CR2 remain independent raw facts. They are not
reconstructed from the fixture's requested access type or expected address.
The preceding 15 stack pushes rely on the mapped IST and non-nesting
precondition: another page fault could overwrite CR2. CLD executes only
after the complete register, CR2 and hardware frame capture.

The frame must be 16-byte aligned and wholly in the lower canonical half.
Saved user RIP/RSP must be nonzero lower-half values; saved user RSP need not
be aligned or mapped for capture. Allowed saved flags are 0x250fd7; required
flags are 0x10202, including RF, IF and the always-one bit. RF remains in the
original frame and is restored by IRETQ for retry of the faulting instruction.

## Separate descriptor and preserved active GS

After capture and the first frame guards, the terminal reads
IA32_KERNEL_GS_BASE directly and treats it as a separate trusted descriptor
pointer. The descriptor is at least 16 bytes, lower-half, 8-byte aligned,
mapped, readable and exclusively owned. Its first qword is the callback
address; the remaining fields belong to the callback's separately documented
state contract. The callback must be a nonzero lower-half native entry.

The terminal performs no GS-relative memory access and no SWAPGS. Actual
user GS therefore remains active, including bases loaded by CPL3 MOV GS.
The callback must preserve both GS base MSRs, active GS, descriptor and IST
ownership, mappings and entry configuration. The callback receives the raw
frame pointer and returns a selected frame under the same user GS context.
The full guards run again before the terminal selects the returned frame,
skips the CR2 word, restores all 15 GPRs, discards the hardware error word and
executes IRETQ. No frame or descriptor mapping proof is inferred from guards.

This KERNEL_GS_BASE contract differs from both the SYSCALL descriptor exchange
and the RF/PIT/e1000 active-GS descriptor. In particular, a page fault nested
inside the SYSCALL SWAPGS window is not admitted by this contract. No common
per-CPU ABI, task GS migration, SMP or general asynchronous entry is claimed.

## Planned evidence

The independent compiler qualification will retain the fresh native bootstrap,
empty-PATH rebuilds, complete GNU-as ordered-opcode oracle, malformed/profile
refusals and unchanged existing ordinary kernel objects. All old independent
compiler locks and overlays will be frozen before and after the bootstrap.

The guest fixture will use actual CPL3 accesses and native HIA PTE publication
plus INVLPG to retry missing-page loads, stores and instruction fetches. Its
independent CPU trace and separate diagnostic IST will observe the real error,
CR2, original GPRs/RF, retry results and GS state. Planned compiler-source
controls target CR2 capture, error-word disposal, GPR order, CLD and IRET.
High addresses, every extended error-code bit, general protection faults,
nested faults and physical hardware remain open unless separately executed.
The diagnostic IST is an observation mechanism, not a production nesting fix.

## Architecture sources

- AMD64 Architecture Programmer's Manual Volume 2, sections 2.6.2/2.6.3,
  8.2.15, 8.4.2 and 8.9: [AMD manual](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf).
  These define the long-mode hardware frame, CR2/error facts, IST switching
  and the responsibility to prevent nested use of the same IST.
- The same manual's RFLAGS RF description explains saved RF on exceptions
  and its clearing after the restarted instruction completes.
