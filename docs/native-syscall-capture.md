# Native SYSCALL capture — compiler-qualified work in progress

This independent compiler profile implements the raw 64-bit SYSCALL entry
and full integer return in authored HIA. The first native bootstrap and
lowering qualification have passed. Actual CPL3 execution and compiler-source
negative controls are still being developed; this checkpoint is not guest
qualification and does not replace the assembly VFS entry.

## Entry contract

The direct LSTAR export is a zero-argument, zero-result terminal under
`hepta.hia.program.syscall.v1`. Its sole operation,
`x86.syscall.dispatch_user()`, requires exactly privilege, atomic, read,
write and trap effects. XCHG with a memory operand is implicitly locked.

The first instruction is SWAPGS. The first memory operation is
`xchg rsp,gs:8`. The incoming active GS base is untrusted, including when
CR4.FSGSBASE is clear: a CPL3 MOV GS can load an allowed descriptor's base.
The kernel descriptor must therefore be installed in IA32_KERNEL_GS_BASE
before entry. SWAPGS transfers it into the active GS base without changing
a GPR or accessing memory.

The independently owned descriptor has two qwords:

| Offset | Meaning |
|---|---|
| 0 | Native callback address, callback(frame) returns selected frame |
| 8 | Kernel stack top; temporarily holds incoming user RSP during capture |

The descriptor must be mapped, writable, exclusively owned by this BSP,
8-byte aligned and wholly within the lower canonical half. Its stack must
already be mapped, writable, exclusively owned, 16-byte aligned and have
room for the capture, guards, ordinary call ABI and callback. These are
preconditions: guards executed after the exchange cannot make an arbitrary
unmapped descriptor or bad kernel stack safe.

The raw export synthesizes SS=0x3b, user RSP, R11, CS=0x43 and RCX, then
pushes all 15 non-RSP GPRs. RCX and R11 contain the architectural SYSCALL
return RIP and saved flags; their pre-SYSCALL values have already been
replaced by the instruction. CLD executes only after both the saved flags
and GPRs have been captured. The complete 160-byte frame has the same
integer layout as the separately qualified user-frame terminal:

| Byte offset | Field |
|---|---|
| 0..56 | R15, R14, R13, R12, R11, R10, R9, R8 |
| 64..112 | RBP, RDI, RSI, RDX, RCX, RBX, RAX |
| 120..152 | RIP, CS, RFLAGS, RSP, SS |

Before the callback, the export checks frame geometry, actual IF=0, caller
CS=0x08/SS=0x10, full saved selectors, lower-half nonzero RIP/RSP, and flags.
The allowed flags are 0x250fd7 and the required bits are 0x202. User RSP
need not be aligned or mapped for capture; a later user memory access must
still satisfy the ordinary mapping rules.

After capture it validates the descriptor geometry and callback address,
restores the descriptor's original stack top, and calls the native
callback with the frame address. The callback may select another admitted
frame, but must preserve the GS bases, descriptor ownership, mappings and
entry configuration. Both frames belong to the same user GS context; this
does not implement task TLS switching.

The returned frame receives the complete guard sequence before RSP changes.
All GPRs are restored, SWAPGS restores the saved user GS base, and native
IRETQ returns to the selected user frame. The operation does not use SYSRET.

## Independence and explicit limits

This descriptor is separate from the existing RF/PIT/e1000 GS ABI. The
existing RF raw entry requires a different caller selector contract.
Concurrent IRQ use of that descriptor is not supported by this new profile.

The tested compiler contract assumes one BSP, SYSCALL enabled, suitable STAR
selectors and FMASK clearing IF. NMI can arrive with IF clear. The windows
between SWAPGS, stack exchange and IRET have not been qualified for mixed
NMI/IRQ entry or arbitrary exceptions. A dedicated fault IST in the planned
qualification fixture is an observation mechanism, not a production NMI
solution. SMP, nested SYSCALL, scheduling, task GS/TLS migration and a
speculative-execution security proof remain outside this checkpoint.

The old Core, kernel, RF and user-frame locks stay unchanged. The original
assembly `gopen_entry` is not removed by this work-in-progress checkpoint.
Full Linux acceptance remains HOLD.

## Compiler evidence at this checkpoint

The actual fresh native bootstrap performs B0 -> B1 -> B2 -> B3 and two
empty-PATH rebuilds from the pinned clean upstream commit
`565ee9bb13c06e6aaf748611747617379b76c4c2`. The authored candidate has 147
functions, 1968 blocks and 10433 operations. Its selected instruction
capacity is 11000; the upstream relocation and workspace bounds remain
unchanged. An earlier choice of 12000 was refused by the relocation-envelope
authoring check before native compilation, and that failure is retained.

The native lowering matches an independently assembled ordered mnemonic
specification. Its export begins exactly at SWAPGS, followed by the
GS-relative exchange; return ends with SWAPGS, IRETQ and a refusal sentinel.
All 36 native guard offsets are recorded. Forty-eight malformed/profile/effect
inputs are refused, the old compiler refuses the new profile, and eight
existing kernel-profile objects remain byte-for-byte identical.

The compiler is SHA-locked only after these actual results. That compiler
lock does not certify guest execution. The next qualification must cover
CPL3 MOV GS, an unmapped user RSP, all integer fields and DF, repeated calls,
callback-selected frames, every post-callback guard class, and actual
compiler-source mutants deleting entry/return SWAPGS.

## Architecture sources

- AMD64 Architecture Programmer's Manual, Volume 2, §4.8.2 and §6.1:
  [vendor manual PDF](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual.pdf).
  Loading a segment selector can update the hidden GS base; SWAPGS exchanges
  the active GS base and the kernel GS base without a GPR operand.
- [Linux x86-64 FS/GS documentation](https://www.kernel.org/doc/html/latest/arch/x86/x86_64/fsgs.html):
  segment-base update mechanisms and their privilege distinctions.
- [Intel SWAPGS speculation guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/speculative-behavior-swapgs-and-segment-registers.html):
  architectural correctness alone does not establish speculative safety.

## Guest development and executor interruption

A real PC round trip passed, followed by 192 completed input runs across PC
and Q35 in development. The campaign then correctly failed because a compiler
with its CLD removed was still accepted. The current QEMU TCG SYSCALL helper
clears live DF from its internal flags representation even when FMASK is only
0x200, while R11 retains the saved user DF. This is an emulator observation,
not evidence that a production CLD is unnecessary on physical hardware.
The exact QEMU source identities and observations are recorded separately.

The executor became unavailable before those guest originals were pushed.
The tool-returned observations are preserved in
`validation/native-syscall-capture-20261207/guest-development-observations.json`;
they do not substitute for the missing original reports, objects and traces.
The guest campaign must be executed again before qualification.

The planned paired DF probes deliberately emit STD after capture and then
either execute or omit CLD. They will be reported separately from the direct,
uninstrumented SWAPGS and register-order compiler mutants. The latest host
driver reconstruction, Make target and paired guest execution remain
unvalidated at this work-in-progress checkpoint.
