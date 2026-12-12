# Native HIA user-mode external IRQ capture and return

The separate `hepta.hia.program.irq-user.v1` profile provides a direct IDT
entry for no-error-code external interrupts from CPL3. Native code captures
all fifteen general registers before using scratch state, admits the raw
160-byte frame, switches GS, invokes a trusted `(frame, state) -> status`
callback, rechecks the original frame and restores it through adjacent
`SWAPGS`/`IRETQ`. The source is `src/x86_native_irq_user.hepta`; the complete
contract is `compatibility/x86-irq-user-abi.json`.

The descriptor is 32 bytes: the existing SYSCALL callback/stack exchange
remain at offsets 0/8, while IRQ callback/state occupy 16/24. The terminal
never writes the descriptor. Its callback preserves the raw frame and both
GS bases and leaves kernel IF clear. A nonzero callback status reaches the
native guard. The original frame is recovered from the ABI stack, so the
callback cannot select a replacement return frame. Resident exclusive stacks,
stable mappings, a trusted callback, one BSP and no nested entry/NMI remain
explicit preconditions. The original user RSP may be unaligned or unmapped.

## Compiler and release qualification

The repository-owned HIA source overlay extends the existing pinned compiler
without replacing its old locks. Three native self-host generations and two
empty-PATH executable rebuilds match. An independently assembled mnemonic
oracle checks lowering, 50 malformed source shapes are rejected, and old
profile objects remain byte-identical. The separate release lock is
`compatibility/hia-irq-user-toolchain-lock.json`.

`tests/test_irq_user_toolchain.py` checks repeated exact native ELF output,
old-profile rejection and 57 corrupted/stale artifact, source and report
inputs. Altered binaries are never executed. The compiler SHA256 is
`d088b932587f56688175e44ef68108b4f81e6ea5b33cc99814154d75c37931ce`.

## Actual hardware-event evidence in QEMU

IDT vector 32 points directly to the native IRQ terminal. Native SYSCALL and
IRQ callbacks share descriptor32 and use separate stacks. SYSCALL arms the
one-shot PIT. User code loads all-register canaries and spins through a
memory-indirect jump that preserves registers and flags. The IRQ callback
copies raw160, checks PIC in-service state, acknowledges/masks IRQ0 and
updates a fixture-owned jump target. It leaves raw160 unchanged. Native
return reaches user code that records its actual registers, RSP, flags and GS.

The external observer compares CPU interrupt traces, the complete native
capture and later user observations; it verifies actual hardware-origin
markers, complete final exception transport, native text and stack guards.
Eight cases on PC and Q35 cover normal return, DF/arithmetic/AC/ID flags,
unaligned mapped and unmapped user stacks, sixteen repeated SYSCALL/IRQ
pairs, and callback-status refusal. The retained campaign passes 16 boots:
46 actual IRQs, 46 SYSCALLs, 44 user returns and two exact guard refusals.
Seven corrupt-observation controls are rejected on each board.

The QEMU ELF is pinned to
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
Its saved IRQ frame includes RF; the CPU trace describes pre-entry live
flags, and user PUSHFQ masks RF. These are checked as distinct observations.
The campaign does not observe RF at the instant IRETQ completes or qualify
physical hardware. Source, tool and compiler identities are reread afterward.

## Reproduce

Use the existing kernel source pin and compiler instructions in `docs/build.md`.
Bootstrap with `make bootstrap-hia-irq-user`, supplying
`HEPTA_IRQ_USER_UPSTREAM_ROOT`, `HEPTA_KERNEL_COMPILER_DIR` and a fresh
`HEPTA_IRQ_USER_COMPILER_DIR`. Then run:

```sh
make test-irq-user-toolchain test-native-irq-user \
  HEPTA_IRQ_USER_COMPILER_DIR=.toolchain/irq-user-compiler \
  HEPTA_KERNEL_COMPILER_DIR=.toolchain/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=.toolchain/syscall-capture-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=.toolchain/user-frame-compiler \
  QEMU=/path/to/qualified/qemu-launcher \
  QEMU_BINARY=/path/to/qualified/qemu-system-x86_64
```

Output directories must be fresh. The dedicated GitHub workflow reproduces
all four compiler profiles and executes release and guest qualification.
The compact source-bound receipt is `validation/native-irq-user-20261212.json`.

## Scope

This qualifies the bounded IRQ component and its tested SYSCALL coexistence.
The [default disk-init timer integration](native-disk-init-timer.md) separately
binds this entry to descriptor32, IDT vector 32, a dedicated RSP0 stack and
continuous native PIT owners. Its four-boot campaign observes 1,447 actual
CPL3 IRQs and 308 syscall/return pairs with default user GS base zero. Those
integrated results are separate from the sixteen fixture boots above. Task
switching, scheduling, NMI, SMP, nested entry, extended CPU state and general
device IRQs remain separate obligations. Whole-Linux acceptance is `HOLD`.
