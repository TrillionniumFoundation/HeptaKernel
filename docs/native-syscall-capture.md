# Native HIA SYSCALL capture

This independent compiler profile implements the raw 64-bit SYSCALL entry
and full integer return in authored HIA. Native bootstrap, independent
lowering checks and 210 actual PC/Q35 QEMU runs pass under the bounded
contract below. Actual CPL3 MOV GS, an unmapped incoming user stack and
compiler-source controls exercise the raw export directly through LSTAR.

The existing assembly VFS entry is not replaced by this qualification.
Full Linux acceptance remains **HOLD**. Boot transport, CPL3 stimulus and
the independent fault observer remain assembly; capture, frame guards,
qualification callback and integer return execute native HIA objects.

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

The descriptor must not overlap the active capture/callback stack or a selected
frame. A selected frame must remain stable through verification and restore
and must not alias scratch stack storage used by guards or calls. Returning
the original captured frame is allowed. Mapping, lifetime and nonalias are
caller obligations, not properties proved by the pointer-geometry guards.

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
NMI/IRQ entry or arbitrary exceptions. A dedicated fault IST in the
qualification fixture is an observation mechanism, not a production NMI
solution. SMP, nested SYSCALL, scheduling, task GS/TLS migration and a
speculative-execution security proof remain outside this checkpoint.

The old Core, kernel, RF and user-frame locks stay unchanged. The original
assembly `gopen_entry` is not removed by this checkpoint.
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

The compiler is SHA-locked only after these actual results. The independently
recorded guest campaign below validates execution; the compiler lock alone
does not certify the guest or a general compiler correctness proof.

## Actual guest qualification

The final Make campaign uses source commit
`508019ecaebb30d30583424a191d237bec44e229`. It compiles the raw terminal,
ordinary kernel callback, existing native MSR setup and existing user-frame
entry twice with an empty PATH. Every entire native text section is bound to
both the ELF64 and executed Multiboot image before and after each execution.
LSTAR is the direct high alias of the native raw export. The assembly fixture
contains one user SYSCALL site and no SWAPGS, IRET or SYSRET.

The user actually executes MOV GS with selector 0x4b. Its descriptor loads
base 0x40003ff8, whose first qword contains a user-readable canary; GS+8 is
unmapped. Default incoming RSP is 0x40004087, also unmapped and unaligned.
Before the first call and after each return the user reads GS and records
its selector. After
return it stores all 15 GPRs before using them as scratch, and records RSP and
RFLAGS. The native callback copies the actual 160-byte captured frame,
observes live flags and both GS bases, and checks restoration of the kernel
stack exchange slot. It can select a distinct frame whose actual RAX differs
from the captured one. No expected register image is substituted for capture.
The callback retains a separate raw-frame log for every repeated call; the
user result area retains the most recent returned-register snapshot.

| Final campaign category | PC + Q35 runs | Required observation |
| --- | ---: | --- |
| Valid inputs | 18 | 78 completed user syscalls, exact GPR/frame/flags/GS return, selected-frame and repeated-call cases |
| Refused inputs | 174 | Exact native guard offset, actual captured frame and no user continuation |
| Direct production compiler mutants | 14 | Seven mutations, each refused by the unchanged positive oracle and then matched to its specific actual consequence |
| Paired DF positive probe | 2 | Inserted STD after capture followed by production CLD; callback sees DF clear and saved/returned user DF remains set |
| Paired DF negative probe | 2 | The same inserted STD with CLD omitted; callback observes live DF and returns null, causing the exact post-frame-null guard |

The 96 distinct input cases include all excluded saved-RFLAGS bits, required
flags, full-qword selector fields, invalid lower-half frame/RIP/RSP geometry,
descriptor/callback admission, actual caller IF/CS, repeated calls, arithmetic
flags, AC, ID, DF and mapped unaligned user RSP. Twenty-two distinct native
guard offsets are exercised by these inputs. The compiler independently
checks the full 36-guard lowering inventory; this is not a claim that all
36 guards are dynamically reachable under the fixture's entry preconditions.

The independent IST observer records actual exception metadata, 20 captured
frame words, the complete callback reservation, user result memory, all 20
fault-frame words and adjacent guards. QEMU's separate interrupt trace must
agree on the vector, error, CPL, instruction, all GPRs, RSP and flags. A
timeout, early termination or missing record cannot pass. The host hashes
25 direct/indirect project inputs, all three executing compilers, QEMU
launcher and actual ELF, Python and GNU build tools before and after the
campaign. Original input bytes, objects, images, controls, process records,
debug records and traces are retained.

### Specific compiler-source consequences

The locked native compiler compiles each deliberately changed Core HIA
compiler source twice with an empty PATH. Its outputs must be identical.
The qualified compiler and compiled subject are never byte-patched.

| Mutation | Actual required consequence |
| --- | --- |
| Delete entry SWAPGS | First XCHG faults at exact LSTAR, CR2=user GS+8, user RSP/GPRs still intact, zero callback calls |
| Delete return SWAPGS | Actual CPL3 GS load faults on the supervisor descriptor page after correct GPR return |
| Push before stack exchange | First instruction faults on the unmapped incoming user stack, with CR2=user RSP-8 |
| Delete IRET | Exact CPL0 terminal sentinel after all GPR pops, RSP=kernelTop-40, restored user GS |
| Exchange capture RAX/RBX | Raw capture and callback log show the swapped fields; user receives those wrong values |
| Exchange restore RAX/RBX | Raw capture and callback log remain correct; actual user register values are swapped |
| Admit an excluded IOPL bit | Selected RFLAGS=0x1202 reaches actual CPL3 |

The pinned QEMU implementation reports page-fault error 0 for the initial
operand read of the incorrect XCHG, and error 2 for the premature PUSH.
The observer binds those separately, including exact instruction and CR2.
The earlier incorrect host expectation of error 2 for both is preserved as
a failed development campaign. This is a QEMU observation, not a physical
processor page-fault-error qualification.

## Architecture sources

- AMD64 Architecture Programmer's Manual, Volume 2, §4.8.2 and §6.1:
  [vendor manual PDF](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual.pdf).
  Loading a segment selector can update the hidden GS base; SWAPGS exchanges
  the active GS base and the kernel GS base without a GPR operand.
- [Linux x86-64 FS/GS documentation](https://www.kernel.org/doc/html/latest/arch/x86/x86_64/fsgs.html):
  segment-base update mechanisms and their privilege distinctions.
- [Intel SWAPGS speculation guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/speculative-behavior-swapgs-and-segment-registers.html):
  architectural correctness alone does not establish speculative safety.

## DF limitation and preserved development history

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
Those lost originals are not counted toward this qualification. The complete
final campaign was executed again and archived before its command returned.

The direct deleted-CLD experiment was also rerun on both PC and Q35. Both
negative campaigns remain **FAIL** because the unchanged observer accepted
the mutant. Their original compiler, source, subject objects, disassemblies,
guest traces and flags records are retained in the stage08 archive. They
are not included in the 210-run final acceptance total.

The successful paired DF probes deliberately emit STD after complete capture
and then either execute or omit CLD. They establish causality for that
inserted live-DF condition and are reported separately from the seven direct
production mutations. They do not erase the direct deleted-CLD blind spot or
establish execution on physical hardware. Production CLD remains present,
with independent GNU-as ordered-opcode and first-memory-operation checks.

## Reproduction and original evidence

See [the bounded receipt and archive inventory](../validation/native-syscall-capture-20261207/README.md).
The final guest report SHA256 is
`930d2c3477d11f2228e3e33d4447d3653fc6dbb2c6f959bf36c7404bf20d2926`.
Its original archive contains 1,505 original files plus their manifest.
The separate compiler archive contains 2,770 original files.

After including `tools/native_syscall_capture.mk` at the top level, run:

```sh
make test-x86-syscall-capture \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/qualified/syscall-compiler \
  HEPTA_SYSCALL_CAPTURE_UPSTREAM_ROOT=/path/to/pinned/clean/hepta \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/qualified/kernel-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/path/to/qualified/user-frame-compiler \
  QEMU=/path/to/qemu-system-x86_64 \
  NATIVE_SYSCALL_CAPTURE_OUTPUT=build/syscall-capture-fresh
```

If QEMU is a launcher, set `QEMU_BINARY` to its actual ELF. Use a fresh output
directory. This target rebuilds all nine qualifying control/probe compilers
from the pinned source, executes both boards, and records the complete
campaign. To reproduce the documented direct-CLD blind spot separately,
invoke `tests/test_x86_syscall_capture.py` with the same compiler/QEMU paths,
`--upstream-root`, `--case direction-flag`, `--control deleted-cld` and a
fresh `--output`; its expected qualification result on this QEMU is FAIL.
