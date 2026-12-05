# Typed full user integer-frame return

The separate **hepta.hia.program.user-frame.v1** compiler profile admits
**x86.irq.restore_user_frame(frame:u64)**. It restores all fifteen integer
registers and returns to CPL3 with IRETQ. It supports the RF bit in a real
page-fault frame and does not impose an alignment rule on the saved user RSP.
It does not implement SYSRET.

## ABI and caller obligations

The operation accepts exactly one scalar argument: the address of an
immutable, caller-owned, supervisor-readable 160-byte frame. Its qwords are:

| Byte offsets | Values, in order |
| --- | --- |
| 0–56 | r15, r14, r13, r12, r11, r10, r9, r8 |
| 64–112 | rbp, rdi, rsi, rdx, rcx, rbx, rax |
| 120–152 | RIP, CS, RFLAGS, RSP, SS |

The caller must establish the frame's mapping, ownership, extent and lifetime
through the terminal operation, valid descriptors and user mappings, and the
continued validity of the supervisor stack during admission. No frame field
is written by the operation. A scalar pointer and the read effect do not
constitute a proof of those ownership properties.

All runtime guards precede the stack commit and register pops:

- The frame pointer is nonzero, 16-byte aligned, and its entire 160-byte
  extent is in the lower canonical half, below 2^47.
- Current IF is clear. Current CS is exactly 0x08 or 0x18; current SS is
  exactly 0 or 0x10. The ordinary SYSCALL entry uses 0x08/0x10;
  a hardware interrupt from CPL3 uses the IDT code selector 0x18 and null
  supervisor SS. These distinct states are admitted directly.
- Saved CS and SS are the full qword values 0x43 and 0x3b, respectively.
  High bits are checked rather than truncated.
- Saved RIP and RSP are nonzero and below 2^47. Saved RSP may be unaligned.
- Saved RFLAGS has no bits outside 0x250fd7 and contains both mandatory
  bits in 0x202. The admitted bits are CF, fixed bit 1, PF, AF, ZF, SF,
  TF, IF, DF, OF, RF, AC and ID. IOPL, NT, VM, VIF, VIP, other reserved bits
  and high bits are refused.

A failed runtime guard executes UD2 before the frame commit. It does not
return an errno. The caller's exception policy owns that trap. Admission
does not promise recovery from an unmapped or maliciously remapped frame.
Once admitted, the terminal replaces RSP with the frame address, pops the
fifteen saved GPRs in order, executes IRETQ and has a UD2 sentinel.

## Explicit compiler profile

The verified source shape is one explicit export, one function, one block,
one u64 parameter, no results, the exact effects privilege/read/trap,
one terminal operation and a trap-user sentinel:

~~~text
hia-asm.v1 hepta.hia.program.user-frame.v1 selfhost_elf
exports(f0)
fn f0(frame:u64) -> () effects(privilege,read,trap) entry(start)
block start(frame:u64)
  _ = x86.irq.restore_user_frame(frame)
  trap user
end
~~~

The original Core and kernel profiles reject this new operation. The new
profile rejects an ordinary-return program, other terminal operations, extra
functions/blocks/instructions, different operand widths, missing or extra
effects, attributes and a non-user sentinel.

tools/hia_user_frame_overlay.py extends the exact pinned upstream compiler
author at its Core-source boundary. It leaves that checkout unchanged.
The overlay authors the verifier and the instruction lowering as normal
Core compiler functions. The executing native compiler uses structured
opcode/ModRM/operand emitters; the implementation does not import an
assembly object, patch a compiled kernel instruction or dispatch on a source
hash. A separate GNU assembler mnemonic oracle checks the ordered native
instruction semantics and all guard branches during qualification.

The new compiler has a separately locked source, executable and flat image.
It retains the 2 MiB compiler workspace, 1 MiB source/output envelopes, 192
functions, 2,048 blocks and 16,000 relocation records. Its explicit
instruction capacity is 11,000, enough for its own additional verifier and
lowering; the prior compiler had 10,000. Existing Core and kernel compiler
locks are not replaced.

## Reproduction

Use a clean checkout of TrillionniumFoundation/Hepta at
565ee9bb13c06e6aaf748611747617379b76c4c2 and a new output directory:

~~~sh
python -B tools/bootstrap_hia_kernel.py \
  --root /path/to/pinned-hepta \
  --output /path/to/kernel-compiler
python -B tools/bootstrap_hia_user_frame.py \
  --root /path/to/pinned-hepta \
  --base-compiler-dir /path/to/kernel-compiler \
  --output /path/to/user-frame-compiler
~~~

The second command reproduces B0 → B1 → B2 → B3, requires identical native
successors, rebuilds the executable twice with empty PATH, reruns the pinned
kernel-profile qualification suite, checks the independent user-return
mnemonic oracle and 34 malformed-source refusals, and verifies
compatibility/hia-user-frame-toolchain-lock.json. The original compiler is
also required to refuse the new source.

Consumers call tools.bootstrap_hia_user_frame.validate_compiler(directory)
before compiling and bind the original object text into the final guest.
The --qualification-only option retains a candidate receipt without
asserting the release lock; it is not a release validator.

## Actual hardware and independent controls

The standalone original-source campaign executes 178 PC/Q35 runs. Twenty-two
are positive runs covering every admitted flag family, both legitimate
current code selectors, null supervisor SS, full-width distinct GPR canaries,
unaligned user stacks and real page-fault recovery. The remaining 156 observe
the exact native UD2 for pointer geometry, current context, full saved
selectors, user addresses, each of the 51 excluded RFLAGS bits and the three
missing-required-bit combinations.

The observer contains no IRET or SYSRET instruction. It records the submitted
frame, an immutable shadow, all fifteen captured GPRs and the actual processor
return frame. The host independently compares each capture with QEMU's
hardware exception trace, checks the exact faulting native instruction, and
binds the unchanged compiled object text to the final ELF and Multiboot image.
Every imported local Python helper is included in the input identity table.

The RF case starts with a genuinely absent user page. Its hardware #PF frame
contains RF. After publishing the missing mapping, the observer sets an
execution breakpoint on the faulting store and invokes the original native
terminal with that exact full frame. Correct RF restoration suppresses the
breakpoint once, the real user store completes, and the user then executes
UD2. An explicit control clears just RF in the prepared frame; it produces
#DB at the still-faulting instruction and is rejected. A timeout or missing
record is never accepted as detection.

Eight additional controls change the authored compiler source, then compile
that source twice with empty PATH using the original locked native compiler.
Those independently produced, deliberately incorrect native compilers emit
their own subject objects. No released compiler or subject binary is patched.

| Compiler-source control | Required independent witness |
| --- | --- |
| Emit NOP in place of IRETQ | CPL0 sentinel after full GPR pops; no user entry |
| Swap the final RAX/RBX pops | Actual CPL3 capture shows exactly the two swapped GPRs |
| Omit mandatory user-IF guard | The forbidden IF-clear frame reaches CPL3 |
| Admit IOPL bit 12 | The forbidden privileged flag reaches CPL3 |
| Omit caller-IF guard | The forbidden interruptible caller reaches CPL3 |
| Widen current-selector admission | Current CS 0x48 wrongly reaches CPL3 |
| Refuse RF | The real #PF recovery frame faults at the native flag guard |
| Require aligned user RSP | A valid unaligned user stack faults before entry |

Together the eight compiler-source controls and the independent RF-input
control contribute 18 detected PC/Q35 runs. The final Make target executes
the complete 178 original runs and all 18 controls:

~~~sh
make test-x86-user-frame-return \
  HEPTA_USER_FRAME_COMPILER_DIR=/path/to/user-frame-compiler \
  HEPTA_USER_FRAME_UPSTREAM_ROOT=/path/to/pinned-hepta \
  QEMU=/path/to/qemu-system-x86_64 \
  NATIVE_USER_FRAME_OUTPUT=/path/to/new-result-directory
~~~

The dedicated native-user-frame-return workflow reproduces both compiler
locks and runs this target. Published local observations use QEMU 10.0.13
with TCG, PC and Q35; a workflow definition alone is not a claimed hosted-CI
result. Compressed source, compiler and guest receipts are retained under
validation/native-user-frame-return-20261205.

## Qualification boundary

This is an experimental x86-64 integer-frame terminal with explicit selector,
address and flag policy. It does not restore SIMD/FPU state, debug registers,
FS/GS bases or address spaces; it does not provide a general scheduler,
interrupt entry, frame allocator or isolation proof. It currently admits
lower-half frame storage only. It does not establish production hardware,
SMP, adversarial remapping or complete Linux compatibility.

The repository's whole-kernel acceptance remains **HOLD**.
