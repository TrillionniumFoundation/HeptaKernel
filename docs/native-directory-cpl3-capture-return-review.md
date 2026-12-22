# Raw SYSCALL capture and return contract for the new directory CPL3 fixture

This is a read-only source review for the new fixture. It ran no bootstrap, HIA compiler, native subject, or guest. The five capture/checker sources listed below were fetched completely at c7cb22b8bfbcedb606a8cd6a15f4579599b3ba72 and again at aaccc8317eb8fea9a7ec979dcbd72173840b5e82; all five are byte-identical across those commits.

## Exact capture release entry

`tools/bootstrap_hia_syscall_capture.py.validate_compiler(directory)` is the existing read-only compiler admission entry. It checks the PASS report/profile/source/text identities, three native generations, two empty-PATH rebuilds, the candidate source, all three compiler binaries, all three B images, the overlay, and the separate base kernel lock.

The capture compiler is SHA256 `117f55eb36f0dacf39b236a518f2e462821ef6f579d5a28bdc30888c50b71c07`.
The candidate source is `470dea05272699924bebefdb26b23794f268142ec2333041a178d8794b52c31d`.
The B1/B2/B3 images are `5880729111d3ca03899a58f261ced66e26ee3fc8a31fef0e5f0f817a74e426e1`.
The complete native capture .text must be `f6fc65e0b8d34c8e0919349adc879f4eb007f634aed8333b911f5307894685dd`.
The overlay is `3780de59cb27b99124c6fcf11e2c033706db9e805e9dfb6a48d5dca34505af8b`; the original kernel lock is `a83d1048f5bbb374e7f8b4bcafee60af8b366dbda4a13df8e30150a5e259beba`.

The HIA source is the exact 192-byte `src/x86_native_syscall_dispatch.hepta`: one zero-argument, zero-result function f0, effects privilege/atomic/read/write/trap, exactly `x86.syscall.dispatch_user()` and `trap user`. A public ELF-symbol alias to native_syscall_capture must preserve the complete original .text; there are no external relocation edges. It is not an ordinary .hia.abi provider.

The original bootstrap qualification explicitly rejects missing atomic/effects, operands/results, wrong profiles/modules/terminators, extra functions/exports/blocks, and operations before or after the terminal. Its oracle is a separately assembled mnemonic specification; the HIA lowering does not read oracle bytes.

## Entry and stack

The first instruction is exact bytes 0f 01 f8 (SWAPGS). The first memory access is exact bytes 65 48 87 24 25 08 00 00 00 (XCHG RSP, GS:8), an implicitly locked memory exchange. The initial user RSP is exchanged into descriptor+8 before any normal frame exists. Thus mapped, exclusive GS descriptor and kernel stack backing are entry preconditions; later geometry guards cannot establish them retroactively.

The terminal synthesizes five IRET words and pushes all 15 general registers, for 160 bytes total. It clears live DF only after both user R11 and saved flags have been captured. The full frame starts at kernel_top−160 and is passed in RDI. Before the callback, the terminal restores descriptor+8 to frame+160, checks the callback address, aligns RSP, then calls through the bound descriptor.

With the required 16-byte kernel-top alignment, alignment adds zero bytes. The callback return address adds eight bytes, so callback-entry debt is 168. A PUSHF/POP guard pair temporarily uses eight bytes below the frame. New callback register saves, locals, callee wrappers, and the complete HIA graph require their own proof on top of this prefix. The old owner guest's 24-byte fixture debt does not apply.

The exact existing helpers are `EntryCursor`, `frame_guards`, and `capture_entry(instructions, symbols)` in `tools/check_disk_init_syscall_exit_stack.py`. The last helper fixes the single callback target to the bound syscall_callback symbol and proves the 160/168-byte prefix, 21 pre-callback guards, and actual instruction encodings. It is not a general permission for indirect calls. Its old whole-image prove/qualify entry must not be used as evidence for the new fixture.

## Frame words and return

| Offset | Captured value |
|---:|---|
| 0 | r15 |
| 8 | r14 |
| 16 | r13 |
| 24 | r12 |
| 32 | r11 (SYSCALL architectural user-flags clobber) |
| 40 | r10 |
| 48 | r9 |
| 56 | r8 |
| 64 | rbp |
| 72 | rdi |
| 80 | rsi |
| 88 | rdx, including all original count bits |
| 96 | rcx (SYSCALL architectural next-RIP clobber) |
| 104 | rbx |
| 112 | rax / syscall number, later result |
| 120 | user RIP |
| 128 | user CS = 0x43 |
| 136 | user RFLAGS |
| 144 | user RSP |
| 152 | user SS = 0x3b |

A callback must return the frame address in RAX. A HIA transaction's status/action must not be returned directly to capture. The original boot callback explicitly reloads its saved incoming frame pointer into RAX before RET.

The terminal runs all 15 frame guards again after the callback, then moves RAX to RSP, restores the 15 registers, executes SWAPGS immediately followed by IRETQ, and retains a final UD2 sentinel. The complete locked .text binds this tail. Saved RIP and RSP must be nonzero lower-canonical addresses; saved user RSP does not need alignment. The live kernel selectors are CS=8 and SS=0x10 with IF clear. The saved selectors are 0x43/0x3b. Saved flags must contain 0x202 and no bits outside 0x250fd7.

The guest's expected register oracle must account for architectural RCX/R11 clobbers. Arbitrary pre-SYSCALL marker values in those two registers do not survive hardware SYSCALL.

## Startup constraints relevant to the new fixture

`native_disk_init_syscall_start(descriptor, callback, stack_top, gdt, capture)` is the original five-scalar Kernel coordinator, produced from the exact retained GS and setup bodies. Its descriptor and stack top must be 16-byte aligned. The descriptor's 16 bytes must not overlap [stack_top−262144, stack_top). Stack top is within [0x140000,0x5df000], and descriptor/callback/low capture are in the existing resident window.

The GS substep requires both IA32_GS_BASE and IA32_KERNEL_GS_BASE initially zero. It installs the descriptor in IA32_KERNEL_GS_BASE. If a fixture wants a nonzero user GS sentinel, setting it before this coordinator causes stale-snapshot status 9; set it only after successful startup in the independently bound fixture.

The coordinator adds 0xffff800000000000 to the low capture address for LSTAR. It requires exact initial STAR/FMASK/LSTAR=0 and EFER=0xd00, validates the GDT, then installs its fixed STAR/FMASK/LSTAR/SCE. Failure after GS installation is not a transactional rollback of that prior write. The fixture must observe the actual successful startup and not treat arbitrary reused MSR state as fresh.

`src/x86_iret_user.hepta` is the original Kernel scalar IRET terminal with five arguments (rip:u64, cs:u16, flags:u64, rsp:u64, ss:u16). It is distinct from the User-frame compiler terminal. The actual selected object/compiler and complete final text must be bound for this new guest.

Mixed IRQ/NMI reentry, external frame/descriptor ownership, and arbitrary fault recovery are not established by the capture lock. This fixture must maintain the specified quiescent single-owner conditions.

## Sources read

At aaccc8317eb8fea9a7ec979dcbd72173840b5e82 (identical at c7cb22b8):
- src/x86_native_syscall_dispatch.hepta — Git blob a62a67bf9072f37bc14091be8f47615e89a0d97c
- tools/bootstrap_hia_syscall_capture.py — b2bb5fca341142178f97817598e530b66deba7d2
- tools/hia_syscall_capture_overlay.py — 01ca84cb1d785294e7f78d435027123f602ff846
- compatibility/hia-syscall-capture-toolchain-lock.json — d8968ac4c3a84a5e319c63b88deb988087332b00
- tools/check_disk_init_syscall_exit_stack.py — 749de8ab93948655e10e5a84413920239ffdbf8d

Additional complete sources read at c7cb22b8: src/disk_init_syscall_start.hepta; tools/author_disk_init_syscall_start.py; tests/disk_init_syscall_start_build_support.py; tests/disk_init_syscall_start_runtime_build_support.py; tests/test_x86_syscall_capture.py; tests/test_x86_vfs_usercopy_syscall.py; arch/x86_64/disk_init_callback_dispatch_boot.S; src/x86_iret_user.hepta. Their required dependencies must remain in the new fixture's own source manifest; this read-only review is not that fixture's compilation or guest qualification.
