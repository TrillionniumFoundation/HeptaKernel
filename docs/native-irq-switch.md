# Native HIA IRQ return to a selected task frame

The separate `hepta.hia.program.irq-switch.v1` profile adds a direct CPL3
external IRQ entry whose trusted callback returns a selected, owned raw160
frame. The entry checks that frame before changing RSP, restores all fifteen
general registers, and executes adjacent `SWAPGS` / `IRETQ`. This is the
return mechanism needed when the scheduler selects another task after a real
interrupt. The entry source is
[`src/x86_native_irq_switch.hepta`](../src/x86_native_irq_switch.hepta), and
[`compatibility/x86-irq-switch-abi.json`](../compatibility/x86-irq-switch-abi.json)
defines its complete contract.

The implementation and compiler are additive. The existing IRQ-user profile
retains its status-returning callback and original-frame return. Its source,
overlay, compiler, ABI and release lock are unchanged and checked during the
new compiler qualification.

## Entry, callback and return

`x86.irq.dispatch_task` is a direct, no-error-code IDT entry from CPL3. It
starts with `PUSH RAX`, captures all fifteen GPRs before using scratch state,
and clears live DF after capture. The saved raw160 layout remains the
existing IRQ-user layout:

| Offsets | Saved words, in ascending address order |
| --- | --- |
| 0–56 | R15, R14, R13, R12, R11, R10, R9, R8 |
| 64–112 | RBP, RDI, RSI, RDX, RCX, RBX, RAX |
| 120–152 | RIP, CS, RFLAGS, user RSP, SS |

The raw frame has sixteen-byte alignment and a complete nonzero lower
canonical 160-byte extent. Initial guards admit the raw frame, live IF/CS/SS,
saved user selectors, saved RIP/RSP and allowed/required flags. After
`SWAPGS`, the entry checks the unchanged descriptor32 layout. The IRQ
callback and state remain at descriptor offsets 16 and 24; its SYSCALL
prefix is neither read nor written by this terminal.

The callback receives `(raw_frame:u64, state:u64)` in RDI/RSI, follows the
SysV ABI and returns the selected owned frame pointer in RAX. Callback entry
RSP is exactly **original TSS.RSP0 minus 168 bytes**: raw160 plus the
eight-byte CALL return address. Returning the original frame is permitted;
returning the former zero success status is refused.

After the callback returns, all fifteen frame guards run against the selected
RAX while execution still uses the original callback stack. Only after these
checks does `MOV RAX,RSP` choose the selected frame. The fifteen POPs then
restore its GPRs, and `SWAPGS` / `IRETQ` consume its hardware return words.
There are 39 guard sites: fifteen before the callback, nine descriptor/state/
callback checks and fifteen selected-frame checks. Refusal uses `UD2`.

## Ownership and hardware obligations

Pointer geometry and frame contents do not establish ownership. The trusted
kernel callback must select a bound, stable, exclusively owned destination
frame and install the destination CR3, TSS.RSP0 and kernel/user GS state
while IF remains zero. The original callback stack must remain mapped and
owned until all selected-frame checks finish and RSP changes. The complete
selected frame must remain mapped and stable until IRETQ consumes it.
Descriptor, callback text, state and stacks have the disjointness and mapping
requirements recorded in the ABI.

The mechanism is scoped to one BSP, excluded NMI/nested entry, a resident
capture stack and unchanged unsaved FP/SIMD state. The terminal does not
dereference the saved user RSP, which may be unaligned or unmapped. The
address-space owner must supply mappings and permissions for subsequent
user execution. Admission of TF, RF, DF, AC or other allowed flags does not
prove that later user instructions cannot fault.

## Actual compiler qualification

The compiler is built from the original Hepta source at
`565ee9bb13c06e6aaf748611747617379b76c4c2`. The original pinned B0 author,
three native self-host generations and two native empty-PATH executable
rebuilds run through
[`tools/bootstrap_hia_irq_switch.py`](../tools/bootstrap_hia_irq_switch.py).
The Python overlay authors HIA source; the successor compilers emit the
subject ELF bytes. GNU `as` supplies an independent mnemonic oracle only.
There is no assembler fallback for the delivered native entry.

The successful compiler campaign, retained under
`build/irq-switch-637657-r3/` in the evidence archive, records:

| Observation | Result |
| --- | --- |
| Native self-host images B1 / B2 / B3 | Three byte-identical 906,511-byte images |
| Standalone compiler and two empty-PATH rebuilds | Three byte-identical 907,001-byte executables |
| Compiler HIA source | 149 functions, 1,970 blocks, 10,417 operations |
| Native terminal text | 637 bytes; export at text offset 24 |
| Selected-frame RSP change | Text offset 604, before the first POP |
| Malformed source/profile refusals | 52 |
| Original compilers refusing the new profile | Kernel and IRQ-user compilers |
| Original kernel objects compared | Eight complete byte-identical objects |
| Other compatibility checks | Byte-identical Core scalar and original IRQ-user entry |
| Source contract tests | Eight passing tests |
| Additional native release readback | Two exact entry objects and one refused wrong-profile input |
| Read-only altered-input refusal controls | 40 |
| Retained successful-build output inventory | 3,040 files, plus the report and bootstrap receipt |

The standalone compiler SHA-256 is
`574e30e5c8b93f0c088fabc09afee5daecd7d772fa39b079e93ad65a8408b894`.
The native entry ELF SHA-256 is
`56b1b68745063c18a0c4821fb85ee148bfdd2d14bce9374c4812842db6b68edb`.
The separate
[`compatibility/hia-irq-switch-toolchain-lock.json`](../compatibility/hia-irq-switch-toolchain-lock.json)
also binds the exact text, oracle, source closure and subject qualification.

The readback controls substitute bytes supplied to the original read-only
validator. They leave the original files unchanged and never execute altered
binaries. The first two bootstrap attempts stopped on absent pinned source
resources; their complete failure outputs remain alongside the successful
run. The initial successful candidate used `--qualification-only`; the final
release lock was then admitted and exercised by the separate native readback.
That initial receipt is retained without rewriting its historical status.

## Reproduce

Use a clean checkout of the pinned Hepta commit and the unchanged qualified
kernel and IRQ-user compiler directories. Bootstrap and execution outputs
must be fresh. The make fragment can be used directly from the repository
root:

```sh
make -f tools/irq_switch.mk check-irq-switch-source

make -f tools/irq_switch.mk bootstrap-hia-irq-switch \
  HEPTA_IRQ_SWITCH_UPSTREAM_ROOT=/absolute/path/to/Hepta \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_IRQ_USER_COMPILER_DIR=/absolute/path/to/irq-user-compiler \
  HEPTA_IRQ_SWITCH_COMPILER_DIR=build/irq-switch-fresh/compiler

make -f tools/irq_switch.mk test-irq-switch-toolchain \
  HEPTA_IRQ_SWITCH_COMPILER_DIR=build/irq-switch-fresh/compiler \
  NATIVE_IRQ_SWITCH_OUTPUT=build/irq-switch-fresh/readback

make -f tools/irq_switch.mk verify-irq-switch-toolchain \
  HEPTA_IRQ_SWITCH_COMPILER_DIR=build/irq-switch-fresh/compiler
```

The final target performs read-only release admission. It launches no native
compiler and supplies no additional execution credit. The bootstrap rejects
`HEPTA_HIA_` owner selectors, checks the pinned source and predecessor release,
retains every generated output, and rereads its source identities afterward.

## Evidence and integration scope

[`validation/irq-switch-20261222/`](../validation/irq-switch-20261222/README.md)
contains a compact summary, full member inventory, archive readback receipt
and complete compressed compiler/readback evidence. Every archived member
was compared byte-for-byte with its original file. The archive preserves
original report paths and source identities; it does not recast earlier
execution under later delivery documentation.

This compiler campaign has **zero guest boots and zero executed hardware IRQ
entries**. Actual PIT delivery, privileged observation, physical frame/root
ownership, destination task execution and integration with the default
runtime require the separate guest campaign. The compiler qualification
does not establish SMP/NMI support, general scheduling, extended CPU state,
nonzero TLS, physical-hardware behavior or full Linux acceptance. The latter
remains **HOLD**.
