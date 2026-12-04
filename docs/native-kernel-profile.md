# Explicit native HIA kernel profile

The ordinary Core v8 compiler remains pinned by
`compatibility/hia-toolchain-lock.json`. The separate
`compatibility/hia-kernel-toolchain-lock.json` admits the native privileged
profile from Hepta commit `565ee9bb13c06e6aaf748611747617379b76c4c2`.
Neither lock silently substitutes for the other.

The extended compiler is a real HIA selfhost compiler. Its upstream authoring
step constructs Core compiler source, then B1, B2 and B3 execute native HIA
machine code. The resulting standalone executable rebuilds itself twice with
`PATH=''`. The kernel bootstrap checks all seven artifact hashes, the exact
source commit, and a clean source checkout before and after qualification.
This bootstrapping boundary still includes Python and GNU ld for B0.

## Build the explicit profile

Use clean Hepta checkouts at the two locked commits. The output directories
must be new so earlier evidence remains available.

```sh
python3 -B tools/bootstrap_hia.py \
  --root /absolute/path/to/hepta-core-f33d8da \
  --output /absolute/path/to/core-compiler
python3 -B tools/bootstrap_hia_kernel.py \
  --root /absolute/path/to/hepta-kernel-565ee9b \
  --output /absolute/path/to/kernel-compiler
make -j2 \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  test-guest-native-pic-eoi
```

`NATIVE_PIC_OUTPUT` selects a new evidence directory on a repeated run. The
existing Core compiler cannot compile the new privileged source; the native
guest test requires this refusal. Missing privilege effects and incorrect
port/value types must also be refused by the kernel compiler.

## Actual guest bridge replacement

`src/x86_pic_irq0_eoi.hepta` sends the master PIC's specific IRQ0 EOI using
typed `x86.io.out8(u16, u8)`. The target compiles it with the kernel compiler
in an empty environment, requires byte-identical repeated compilation, and
links those exact text bytes into the existing PIT, CPL3 A/B/A and private-CR3
guests. `HEPTAKERNEL_NATIVE_PIC_EOI` selects this implementation explicitly.
There is no assembly EOI fallback in these images.

`arch/x86_64/native_pic_eoi.inc` only adapts the interrupt context to the SysV
calling convention: it preserves the caller's registers and aligns the stack.
PIC/PIT initialization, interrupt entry and return, serial diagnostics and the
independent hardware ISR readback remain architecture bridge code. The
ordinary guest targets continue to exercise the earlier profile independently.

The native target retains the original missing-EOI, missing-wake, wrong-order,
lost-register, restarted-task, invalid-return-frame and private-root controls.
It additionally compiles two dishonest HIA subjects: one omits EOI and one
acknowledges IRQ1. The existing hardware observers must reject both on PC and
Q35. The private-root success case retains the independent CPL3 CR3 trace.
Successful opcode inspection alone does not satisfy the target.

The integration evidence is retained in
`validation/privileged-integration-20261203/report.json`:

| Local qualification on QEMU 10.0.13 | Result |
| --- | --- |
| Privileged primitive hardware and terminal-frame controls | 202/202 pass |
| Native PIC EOI in existing PIT/CPL3/private-root guests and mutants | 32/32 pass |
| Earlier Core-profile PIT/CPL3/private-root guests | 24/24 pass |
| Cumulative two-CPU external IRQ fixture | RF-frame refusal retained; open |

The reports include exact source, compiler, object, image and log hashes.
The native PIC function source is
`0e38e2156f312c74d39dd5ea506eaa8eff42c4141fdcf94916523b36c875c622`;
its raw compiler object is
`2c6a6983765daf0dae5bf0be48804fe94b1caad3e406d1e3783c18b64e88154a`.

## Integrated privileged scheduler ancestry and remaining refusal

The cumulative implementation at HeptaKernel
`b59accdf5ce1c248c951a936a936cae358603f36` includes the prior xAPIC timer,
terminal dispatch, native scheduler stack, per-CPU IRQ, slab, page ownership,
audit CR3 and interrupt-flag admission work. Its 420 added paths are retained
alongside the current guest, syscall, VFS and networking sources.

The inherited QEMU harnesses supplied `-no-shutdown`, which causes QEMU
10.0.13 to stop after `isa-debug-exit` instead of returning its status. The
tracked invocation fix removes that option and keeps `-no-reboot`, timeouts,
exact exit status and independent markers. The compiler checkout and native
subject code are unchanged. Original timeout evidence and the successful
primitive rerun are retained separately.

The Hepta observer-only fix is recorded in
`tools/patches/hepta-qemu10-debug-exit.patch` (local Hepta commit
`c993ad9668c82015a1ac3628321453ecd98afe03`). The adoption workflow applies it
to a separate observer worktree after the clean pinned bootstrap, then runs
the original privileged, user IRETQ, integer-frame and raw-IRQ hardware
controls. The pinned compiler checkout is never edited by that patch.

The current two-CPU external IRQ fixture still exposes a distinct refusal on
QEMU 10: its saved interrupt frame contains RFLAGS.RF, while the inherited
native frame contract refuses RF. This is not counted as a passing scheduler
test and is not hidden by accepting a different marker or modifying the
compiler pin. Primitive and PIC EOI qualification do not close that blocker,
general device authority, SMP reclamation or full Linux acceptance.

## Native PIC initialization and PIT channel-0 programming

`make test-guest-native-pic-pit` adds two real privileged HIA components to
the same IRQ, CPL3 A/B/A and private-CR3 guests. The separate pinned kernel
compiler emits both objects directly. `HEPTAKERNEL_NATIVE_PIC_PIT_INIT`
selects their call paths explicitly; the earlier EOI-only target continues
to qualify the previous implementation independently.

`src/x86_pic_init.hepta` reads actual RFLAGS and requires IF=0 before its
first device write. It emits the paired 8259 ICW sequence, maps the master
and slave to vectors 0x20 and 0x28, programs cascade identities 4 and 2,
selects 8086 mode, masks the slave completely and enables only master IRQ0.
It returns 0 on completion or 16 when interrupts are enabled. The caller
must own both controllers and keep other CPUs from programming them.

`src/x86_pit_channel0_arm.hepta` similarly requires IF=0, accepts an explicit
nonzero 16-bit count, and writes channel 0's low/high-byte, binary mode-0
command followed by the actual low and high count bytes. Zero is refused
with status 6 before any device write; IF=1 is refused with status 16.
The guest uses the existing 32,768-tick one-shot contract and invokes the
same HIA function on every rearm. Count zero is not an alias for 65,536 in
this component's ABI.

The architecture adapters preserve volatile registers and align the stack
for SysV calls. Their independent observers read back both PIC masks and
the PIT status and latched count before waiting for interrupts. The count
range belongs to the fixed instruction-count-controlled guest; it is not
a general timing guarantee. Actual IRQ0 ISR observations, two HLT wakes,
CPL3 GPR preservation, A/B/A order and the private-CR3 trace retain the
original hardware checks. Complete native text is compared with both the
ELF64 guest and the final Multiboot image.

Additional compiled HIA controls omit PIC programming, set either wrong PIC
mask, omit PIT programming or its high byte, choose the wrong mode, and
reverse divisor byte order. Separate actual IF=1 and zero-count calls must
leave PIC masks and a previously programmed PIT mode unchanged; removing
each admission predicate must be caught. Ordinary Core and incorrectly
typed/effected privileged sources are refused independently. The test's
negative controls require explicit guest refusal exits, not timeouts.

The operational ICW, PIT programming and IRQ0 EOI now execute HIA in these
selected images. Interrupt entry/return, the initial long-mode bootstrap,
diagnostics, the independent observers and teardown masking remain the
architecture bridge. The native frame contract and recorded external-IRQ
RF discrepancy above are unchanged.

The actual local QEMU 10.0.13 campaign passed **58/58** PC/Q35 cases with
native PIC/PIT setup, followed by **32/32** cases under the original
EOI-only target. Ten compiler/profile rejection checks passed. The new
PIT and PIC sources each compiled twice in an empty environment with
identical complete objects. The retained records are in
`validation/native-pic-pit-20261204/`: both initial environment failures
(missing firmware and NIC ROM), the successful 58-case run and the
original 32-case regression remain separate. No native frame flag mask,
compiler pin, source/output capacity or test timeout was changed.

## Native activation of the HIA-built interrupt table

`make test-guest-native-idt-pic-pit` composes the PIC/PIT implementation with
`src/x86_idt_activate.hepta`. After the existing HIA installer constructs the
256 actual IDT entries, this native function executes `x86.idtr.load` on the
guest's aligned ten-byte descriptor. It admits only IF=0 and a 16-byte-aligned
address in [4096, 2^47), returning 16 for IF=1 or 6 for an invalid address
before LIDT. The descriptor must be readable and describe the caller-owned
table; address shape alone does not establish those ownership conditions.

`HEPTAKERNEL_NATIVE_IDT_LOAD` replaces the architecture bridge's initial
LIDT with the native call. The observer independently reads SIDT, requires
the exact IDT base and 4095 limit, and checks the six-byte output canary.
The final guest disassembly must contain exactly one LIDT, inside the
original HIA text. A compiled subject that omits the operation must leave
zero LIDT instructions in the complete image and fail live SIDT readback.
Separate native subjects load the wrong base or the wrong limit and must
fail that same hardware observer before interrupts are enabled.

The combined gate retains every PIC/PIT and EOI control, actual IRQ0
acknowledgements, CPL3 A/B/A transitions, private CR3 traces and deliberate
user faults. Additional real calls present IF=1, an unaligned pointer, zero
and an address outside the admitted low half; each must preserve the whole
SIDT observation. A compiled IF-check bypass must be rejected independently.
Both compiler profiles retain their locks and the original hardware timeouts.
The ten-byte descriptor storage and independent SIDT observer remain in the
architecture fixture. The operation now performed by HIA is the actual
interrupt-table activation, alongside the existing native table construction.

The publication checkpoint passed **74/74** PC/Q35 scenarios and all
15 compiler/profile refusals on QEMU 10.0.13. It was built from an isolated
Git archive of `807cabb40e26b54517a45d02b50d4b3e40ce8e3a` with only the IDT
implementation overlaid; its boot source excludes the parallel guest-I/O
hooks. The complete report and all 74 guest logs are retained in
`validation/native-idt-pic-pit-20261204/`, alongside the earlier separate
working-tree campaign. Complete native IDT, PIC, PIT and EOI text identities
were checked in each final image, and every observer source was reread
unchanged before PASS. Hosted CI separately executes the legacy, EOI,
PIC/PIT and combined IDT targets on published `main`.

## Native activation of the HIA-built task state segment

`make test-guest-native-tss-idt-pic-pit` additionally selects
`src/x86_tss_activate.hepta`. The existing native Core functions construct
the TSS descriptor and initialize its state. The new kernel-profile function
reads actual RFLAGS and STR, admits the initial BSP selector, and executes
`x86.tr.load`. `HEPTAKERNEL_NATIVE_TSS_LOAD` selects this call at the existing
activation point in `boot.S`; the selected image has no assembly LTR fallback.

| Live condition | Native result | Hardware mutation |
| --- | --- | --- |
| IF=0, selector=0x20, STR=0 | 0 | LTR activates the caller-owned TSS |
| IF=1 | 16 | None |
| Selector differs from 0x20 | 6 | None |
| The task register is already active | 9 | None |

This is the fixed BSP startup contract. The caller must have installed the
valid available TSS descriptor in its owned GDT; numeric selector admission
does not establish descriptor ownership or validity. Arbitrary selectors,
per-CPU descriptor allocation and replacing an active TSS require separate
contracts. The compiler's privilege and trap effects remain required.

The architecture observer snapshots the full 16-byte TSS descriptor and
the actual task-register selector before the call. After successful native
activation it independently requires STR=0x20, an access byte of 0x8b, and
the descriptor to differ only by the hardware busy bit. Its upper eight
bytes must remain identical. Actual IF=1, RPL3 selector 0x23, null selector
and LDT selector 0x24 calls must preserve STR and every descriptor byte.
A repeated call after successful activation must return 9 and preserve
the already busy descriptor, avoiding a second LTR on a busy TSS.

The runner also modifies the normal compiler object's unique three-byte
LTR instruction (`0f 00 d8`) to three NOPs. This deliberately modified
artifact is identified separately from compiler output, with original and
mutated object/text hashes. Its final image must contain zero LTR
instructions and fail the live STR observer. A separately compiled IF-check
bypass must fail the IF-enabled fixture. Ordinary subjects retain exactly
one LTR, inside the complete native HIA text whose bytes are checked in
both final ELF64 and ELF32 images.

The source-exact publication checkpoint passed **88/88** PC/Q35 scenarios
and **19** compiler/profile refusals on QEMU 10.0.13. It used an isolated
archive of `71d283fd84cd2ff571dad100f147070d3009a31a` with only this TSS
implementation overlaid. All 74 preceding IDT/PIC/PIT/EOI cases remain in
the combined campaign, including actual CPL3 A/B/A returns, saved-register
checks, private CR3 traces and deliberate user faults. The full report and
88 guest logs are retained in `validation/native-tss-idt-pic-pit-20261204/`.
Observer sources, linked legacy prerequisite objects and the pinned
compiler are reread unchanged before PASS. The original targets remain
available alongside the new combined target in hosted CI.

This closes native TSS activation for the selected BSP fixtures. The
protected-mode entry, GDT activation, control-register transitions and
remaining interrupt entry/return architecture code still have explicit
assembly responsibilities. Physical-hardware qualification and full Linux
acceptance remain open, and the strict RF frame contract is unchanged.

## Native CR3 writes during actual private-address-space switches

`make test-guest-native-cr3-switch` composes the preceding hardware paths
with `src/x86_cr3_switch.hepta`. `HEPTAKERNEL_NATIVE_CR3_SWITCH` replaces
the actual CR3 write in `pit_cpl3_switch_root64` with the native operation.
The existing Core gate first checks the real control-register mode and
physical-address width. The fixture continues to select from its two
owned, initialized roots, whose kernel mappings cover the native function,
the active supervisor stack and the return continuation.

The new native function reads actual RFLAGS and CR3. It requires IF=0,
a supplied CPUID width in [32, 52], and a nonzero, 4096-byte-aligned candidate
below that width's limit. It compares the complete live CR3 against the
expected old value, including low flags, before executing `x86.cr3.write`.
It returns 16 for IF=1, 6 for malformed width/address inputs, 9 for a stale
expected root, and 0 after the write. Refusal paths execute no CR3 write.
An already-current candidate is allowed, as exercised by the initial
transition into A.

This operation assumes exclusive BSP ownership with maskable interrupts
disabled. The caller supplies the actual previously sampled CPUID width
and owns both valid page-table roots; range/alignment checks alone cannot
prove that the candidate maps executable code or a usable stack. The
existing mode gate excludes PCID and five-level paging. This helper's
candidate contract additionally excludes low CR3 flags and no-flush
requests. NMI ownership, SMP handoff and address-space lifetime require
separate protocols.

Independent assembly reads actual CR3 after the native call and retains
the existing CPL3 A/B/A root, stack, private-leaf and fault observers. The
final task-switch function must contain the native adapter call and no
assembly CR3 write. The complete native text is checked in both linked
ELF formats. A controlled machine-code mutation replaces the native
`0f 22 d8` write with NOPs; it must fail live CR3 readback when switching
from A to B. Separately compiled IF-check and expected-old-check bypasses
must fail their real hardware admission fixtures.

Refusal cases present IF=1, a different expected root, an expected value
with the same root address but a changed cache flag, a null candidate,
an unaligned candidate, an address at 2^52, and widths 31 and 53. Each
must return the specified refusal and leave the entire actual CR3 value
unchanged. The same-base flag test prevents an address-only comparison
from satisfying the expected-old contract.

The source-exact checkpoint passed **110/110** PC/Q35 cases and all **24**
compiler rejection checks. The rejection count includes the ordinary-Core
EOI refusal, which is separately reported from the five grouped counters
in the hardware report. All prior 88 cases remain in the combined target;
30 cases select the native CR3 path. Every legacy prerequisite object was
rebuilt from an isolated archive of
`ac6a869192122af886ec5f8e62ef50c0ea3b4790` with this implementation overlaid.
The compiler, executable observer sources and linked prerequisite objects
were reread unchanged before PASS.

`validation/native-cr3-switch-20261204/` retains the full hardware report,
all 110 guest logs in a lossless JSON container, the Make command log and
the exact CPL3 trace excerpts. Both machines record roots
`0x135000 -> 0x19c000 -> 0x135000`, bound to the final image's A/B root
symbols. The protected-mode boot's initial CR3 installation and other
unselected paging fixtures retain their explicit architecture code. The
compiler pins, RF contract, hardware timeouts and full-Linux HOLD verdict
are unchanged.
