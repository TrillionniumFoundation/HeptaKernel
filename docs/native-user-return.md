# Full native integer return to user mode

The anonymous-memory guest has an explicit `--native-return` campaign. It uses
native HIA to construct a complete user integer frame and the separately
qualified `hepta.hia.program.user-frame.v1` terminal to restore it with IRETQ.
Both syscall and page-fault returns follow this path. The selected assembly
observer contains no IRETQ or SYSRETQ; the one remaining WRMSR belongs to the
early 32-bit mode transition. Initial user entry and SYSCALL MSR setup retain
their previously qualified native components.

This is a full integer-frame IRET path. It does not implement a native SYSRET
instruction, SIMD/FPU state, general signals, privilege ownership proofs, or
the complete Linux return path. Bootstrap, interrupt/syscall register capture,
fixed memory-workload coordination and independent observation remain explicit
assembly. The older native-entry and legacy-return campaigns remain separate
regressions.

## Why the separate compiler profile is necessary

The original kernel compiler remains pinned and unchanged. Its scalar
`x86.irq.iretq_user` supports initial entry without restoring all registers and
refuses RFLAGS.RF. Its `x86.irq.restore_kernel_frame` restores a CPL0 frame with
kernel selectors. Neither can return an arbitrary captured CPL3 integer context
or preserve an actual page fault's RF bit.

The new compiler profile admits `x86.irq.restore_user_frame(frame:u64)` with
`privilege,read,trap` effects and a mandatory terminal `trap user`. The exact
terminal source is `src/x86_user_iret_frame.hepta`. The anonymous-memory campaign
requires both unchanged earlier compilers to reject that exact source, compiles
it twice with the new locked compiler in an empty PATH, and compares its complete
native text with the independent compiler qualification. It binds the same
bytes through symbol renaming, final ELF linking and Multiboot conversion.

The profile uses its own compiler lock and reproducible HIA compiler overlay.
It does not replace the original Core or privileged compiler locks. Compiler,
overlay, qualification, source, object, linked image and raw output identities
are checked before and after each guest campaign.

## Integer frame and current-CPU contract

The terminal consumes exactly 160 bytes at a caller-owned, 16-byte-aligned
supervisor address. The frame pointer and its last byte must be nonzero lower-half
canonical addresses. The caller retains ownership of the immutable frame and
the valid descriptor tables and user mappings throughout the terminal operation.

| Qword positions | Contents |
| --- | --- |
| 0 through 7 | R15, R14, R13, R12, R11, R10, R9, R8 |
| 8 through 14 | RBP, RDI, RSI, RDX, RCX, RBX, RAX |
| 15 through 19 | RIP, CS, RFLAGS, RSP, SS |

All checks precede the stack switch and register restoration. The caller must
be at CPL0 with IF clear. Current CS admits the actual SYSCALL selector `0x08`
and IDT selector `0x18`; current SS admits exactly `0x10` and the null SS installed
by an actual CPL3 exception entry.
Saved user selectors are exactly CS `0x43` and SS `0x3b`. Saved RIP and RSP must
be nonzero lower-half canonical addresses. The saved user stack pointer does
not acquire an artificial alignment restriction from the supervisor-frame ABI.

The allowed RFLAGS mask is `0x250fd7`, with mandatory bits `0x202`. It includes
the ordinary arithmetic flags, TF, IF, DF, OF, RF, AC and ID. IOPL, NT, VM,
VIF, VIP, reserved bits and high bits are refused. Actual page-fault RF remains
in the saved frame; the caller does not clear it to fit the earlier initial-entry
primitive. The terminal restores all 15 integer registers and performs IRETQ.
No successful ordinary return follows it.

## Native construction from the real captures

`src/x86_user_return_frame.hepta` is ordinary Core HIA. Its six pointer/length
arguments describe an immutable 176-byte request, a 16-byte mutable receipt,
and a distinct 160-byte mutable output. It performs complete preflight before
writing any output byte. On a refusal, the complete output remains unchanged.

The request begins with seven little-endian qwords:

| Position | Meaning |
| --- | --- |
| 0 | Kind: 1 for syscall return, 2 for page-fault return |
| 1 | Syscall result; must be zero for a page-fault request |
| 2 through 6 | Desired RIP, CS, RFLAGS, user RSP and SS |
| 7 through 21 | Captured RAX, RCX, RDX, RSI, RDI, R8, R9, R10, R11, RBX, RBP, R12, R13, R14, R15 |

These capture qwords come from the actual saved registers. The native constructor
reorders them into the terminal ABI. For syscalls it substitutes only the returned
RAX value, requires captured RCX to equal the desired continuation, and requires
captured R11 to equal the requested flags. The existing syscall admission still
binds that continuation to the actual user call site. For page faults it preserves
all captured GPRs, including RAX, and retains the complete captured RFLAGS while
using the explicitly selected recovery continuation.

The bounded caller profile requires user RIP and RSP in `[4096,2^47)`, the exact
user selectors above and the same allowed/required flags as the terminal. It
does not validate arbitrary register values as addresses: noncanonical numbers
in ordinary saved GPRs must survive unchanged. No frame construction function
grants ownership of the pointed-to user memory.

| Status | Refusal |
| --- | --- |
| 1 | Receipt extent differs from 16; receipt and output untouched |
| 2 | Request extent differs from 176 |
| 3 | Output extent differs from 160 |
| 4 | Unsupported request kind |
| 5 | Invalid user RIP |
| 6 | Invalid user RSP |
| 7 | Incorrect user selectors |
| 8 | Disallowed or missing RFLAGS bits |
| 9 | Syscall RCX does not match the continuation |
| 10 | Syscall R11 does not match the flags |
| 11 | Nonzero result field in a page-fault request |

Success writes `(0,20)` to the receipt and the complete 20-qword frame to the
output. Other recognized refusals write `(status,0)` to the receipt. Extent
preflights do not read later inaccessible buffers. The caller must provide
valid disjoint capabilities for all declared spans.

## Actual guest composition and independent observations

Every SYSCALL first exchanges the user stack pointer for owned supervisor
storage and captures all 15 GPRs. The normal memory path runs unchanged: native
admission, physical allocation, zeroing, ledger transition, shadow construction
and atomic publication. The new native constructor then creates the return
frame. Before invoking the terminal, the adapter resets the exchange slot to
the supervisor stack top for the next call. It does not restore registers or
execute a privilege-return instruction itself.

The page-fault path also captures all 15 GPRs before compiler-generated code.
It records the original hardware fault frame, selects the independently checked
continuation and invokes the same constructor and terminal. It never strips RF.
The TSS stack remains available for the next exception, and the terminal abandons
the current supervisor stack only after its own complete preflight.

For every prepared return, the raw observer records the actual capture request,
complete native output frame, and current CS, SS, RFLAGS and supervisor RSP.
The host reconstructs every byte independently, checks the exact continuation,
result, selectors, saved flags and linked owned buffer extents, and verifies that
the caller is still on the supervisor stack with IF clear. These records are
checked alongside every ledger, PMM buffer, page table and original hardware
fault frame.

The user workload checks all 12 syscall-preserved GPRs after every returning
call. After every expected page fault it checks all 15 GPRs. Its scratch storage
is on the user stack; the existing sentinel at the stack top remains untouched.
The complete program retains its 73 actual syscall instructions and 17 exact
page faults, including two instruction-fetch faults, executable-memory tests,
initial NONE/READ mappings, partial protection before ENOMEM, real ownership
checks and complete allocator cleanup.

Three additional controls test the new composition. Deleting the actual native
IRET reaches the exact CPL0 UD2 sentinel after the register pops. Replacing the
native R12 restoration with a pop into RAX leaves a deliberate supervisor R12
poison, and the real user comparison reports that exact wrong value. A separately
compiled HIA constructor mutation puts R13 into R12's slot; the same user check
reports the precise wrong register value. Generic exceptions and timeouts cannot
satisfy those controls.

The Core constructor independently passes 1,368 state-model cases, 2,736 exact
start/end guard-page calls and seven compiled source mutations. The guard worker
also checks three inaccessible-pointer preflights. Model cases include all
refusal statuses, every flags bit, address/selector boundaries, unaligned valid
user stacks, arbitrary 64-bit GPR values and exact all-or-nothing output behavior.

The integrated native-return campaign passes 62 PC/Q35 runs, with 1,480 syscall
transitions, 286 exact page-fault frames and 1,766 independently reconstructed
prepared return frames. Each ordinary guest completes all 73 syscalls and 17
faults through native IRET. The six added negative runs require their exact
deleted-terminal or wrong-register witness; a prepared frame alone does not
establish a successful return. The raw Linux oracle retains 69 comparisons and
17 actual SIGSEGV probes. The separately retained prior native-entry and legacy
campaigns pass 56 and 40 runs respectively.

Complete reports, all 158 raw guest outputs, the Core constructor result and
their hashes are retained in
`validation/guest-anon-native-return-20261205/`. Every campaign freezes and
revalidates its complete source/test inputs and original/native-mutant artifacts.
The full-return report also binds the separately qualified compiler and both
old compilers' rejection of the new terminal source.

## Reproduction

Reproduce the original Core and privileged compiler pins first. Then reproduce
the separate user-frame compiler from the same clean privileged-source checkout:

```sh
python3 -B tools/bootstrap_hia_user_frame.py \
  --root /path/to/hepta-kernel-565ee9b \
  --base-compiler-dir /path/to/kernel-compiler \
  --output /path/to/user-frame-compiler
make -f Makefile -f tools/guest_anon.mk test-x86-user-return-frame \
  HEPTA_COMPILER=/path/to/core-compiler/native-compiler
make -f Makefile -f tools/guest_anon.mk test-guest-anon-native-return \
  HEPTA_COMPILER=/path/to/core-compiler/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/path/to/user-frame-compiler
```

The dedicated anonymous-memory CI workflow rebuilds all three explicit pins and
runs the Core constructor, complete native-return campaign, earlier native-entry
campaign and legacy campaign. Full Linux acceptance remains HOLD. Address-space
ownership, NMI/SMP coordination, SIMD/FPU context, signals, arbitrary VMAs and
general exception recovery remain separate obligations.
