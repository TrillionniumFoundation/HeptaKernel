# Native HIA descriptor activation coordination in the disk-init runtime

The activation-start layer appends one caller to the preceding 92-object
runtime. Its 93-object inventory shares the original IDT and TSS terminal
objects. The existing ordinary graphs and all predecessor objects remain
unchanged. Assembly supplies the observation view, actual IDTR operand and TSS
selector, then checks the complete returned status before memory admission.

The existing component contract is documented in
[native-disk-init-activation-start.md](native-disk-init-activation-start.md).
Its controlled-import host qualification remains separate from guest execution
of the original privileged terminals and from complete runtime qualification.

## Publication and architecture boundary

`native_disk_init_activation_start` consumes a 32-byte mutable observation root,
an IDTR address as u64, and a TSS selector as u16. Its four machine arguments are
the observation pointer and length in RDI/RSI, linked `idt_ptr` in RDX, and
selector `0x20` in RCX. The root is the existing `activation_state` allocation.

The HIA caller increments the IDT count, calls the original IDT terminal, and
publishes its full u64 result. A nonzero result returns before changing either
TSS observation or invoking the TSS terminal. After IDT success, the caller
increments the TSS count, invokes the original terminal, and publishes and
returns its full result. Counters wrap as u64; no prior status is cleared early.
Incorrect observation lengths return `-22` before a write or imported call.

The outer architecture transport preserves this ordering:

1. The existing native descriptor constructor succeeds.
2. Activation-start receives the exact resident observation and scalar inputs.
3. A complete u64 result is checked; any refusal reaches the existing fatal stop.
4. Memory admission begins only after both terminal operations succeed.

The original terminal sources remain `src/x86_idt_activate.hepta` and
`src/x86_tss_activate.hepta`. Their bodies and kernel compiler are unchanged;
only their public ELF export names are adapted, as in the predecessor runtime.
The new layer introduces no resident root, early mode-switch operation or new
privileged opcode. Exclusive single-BSP ownership, masked interrupts, the active
GDT, admitted table bytes and a valid bootstrap stack remain entry obligations.

## Native custody

`tests/disk_init_activation_start_runtime_build_support.py` authenticates the
exact `stop-start-runtime/report.json` path, length and digest before parsing it.
It runs the predecessor verifier and requires the entire 92-object prefix to
remain unchanged, including object order and every original digest. Fields that
are not explicitly extended remain equal to their predecessor values.

The component builder independently compiles the new caller and both original
terminals twice with an empty `PATH`. The runtime layer compares each terminal's
complete original compiler output and renamed object with the corresponding
existing runtime object. It appends only the activation caller. The independent
three-object component image remains a static custody artifact, never a loaded
host image containing privileged terminals.

## Two independently typed bootcall metadata blocks

The released compiler still emits `hepta.hia.program.bootcall.v1`, contract 6,
with `.hia.babi` metadata and the `HIABCW01` header. No compiler-locked source or
toolchain lock changes for this integration. The final section is the ordered
concatenation of the original input sections:

| Original object | Object index | Offset | Bytes | Records | External calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| Stop-start | 91 | 0 | 672 | 2 | 1 |
| Activation-start | 92 | 672 | 992 | 3 | 2 |
| Complete aggregate | — | 0 | 1,664 | 5 | 3 |

Object indices are zero-based. Each block retains its own original header and
record layout; the records are not rewritten into a single compiler object.
`tests/disk_init_bootcall_runtime_binding.py` reads every original input digest,
finds all metadata contributors in the authenticated link inventory, and checks
their independently supplied import/export signatures with the unchanged
`tools/bootcall_contract.py` object observer. It requires the exact concatenation
in both ELF containers, including section type, flags and alignment. Missing,
extra, shifted, reordered, duplicated or overlapping metadata cannot satisfy
the contiguous byte equality. The input inventory order and contributor order
are checked; physical text order of metadata-free objects is a separate concern
of the complete runtime binding.

The observer resolves only the declared rel32 calls and compares the entire
caller text, then rereads every original object. The runtime layers separately
bind the complete shared terminal text and compare all predecessor native
regions in both images. The stop-start layer accepts a larger aggregate only
when its entire original object and signature prefix is retained. Its default
single-caller use still requires the exact 672-byte section. The outer runtime
owner authenticates the appended component and complete aggregate inventory.

Final linking seals all 93 native objects and the assembly observer. Ordinary
closed-graph sizes remain unchanged. These structural checks do not grant an
ordinary graph or general mixed-profile native prelink qualification.

## Stack and end-to-end evidence

The complete boot proof must traverse the new caller and both original terminal
paths. The IDT and TSS calls execute sequentially, so their separate peaks are
compared rather than summed. The reservation remains 65,536 bytes with the same
three-times-maximum plus 4,096-byte admission rule. Fault, syscall and callback
proofs retain their existing reservations and must bind the changed final image.

Guest acceptance must preserve the complete observation `[1,0,1,0]`, the IDTR
and GDTR operand bytes, actual CPU IDTR/GDTR/TR readback, and the separately
observed in-memory TSS busy bit. The observer in
`tests/disk_init_runtime_support.py` already distinguishes CPU state from stored
descriptor bytes. The PC/Q35 runtime, process and early-stop campaigns must
continue to use the exact final image and qualified QEMU executable.

The source and builder define these required gates; they do not supply a new
guest result or measured full-runtime stack bound by themselves. Component
host reports, transport execution, static metadata/text controls and actual
guest reports keep separate execution counts and identities. Further faults,
NMI/reentry, SMP, general scheduling, compiler correctness and full Linux
compatibility remain outside this bounded migration. Whole-Linux acceptance
remains `HOLD`.

## Current boot-observe transport compatibility

The current 100-object runtime retains the historical 93-object activation
layer above. Its successful activation boundary now captures the caller's RSP
in RCX and calls the original `native_disk_init_boot_observe` object with event
2 and the existing 512-byte `exec_fetch_context` view. That view is the same
allocation as `runtime_state`. The observer owns the eight-byte publication at
offset 232. The architecture bridge checks the complete returned u64 before
entering memory admission.

`activation_start_binding` authenticates the entire 34-byte observation bridge,
including its argument setup, exact call target and full-width refusal branch,
in both ELF containers. The original 81 rejection controls remain mandatory;
the observation-root displacement control now addresses its actual location
in the LEA instruction. The shared observation parser accepts both original
ELF64 and ELF32 image containers without changing the instruction contract.

The v2 activation transport campaign links the authenticated original activation
caller and boot observer alongside the unchanged controlled IDT/TSS observers.
It copies the complete current production fragment, binds both native texts,
and preserves the activation `.hia.babi` metadata plus the observer's exact
352-byte `.hia.abi` section. Its host allocation gives `exec_fetch_context` and
`runtime_state` the same address. The `native_disk_init_memory_admit` symbol is
an explicit alias of the harness return boundary; no memory-admission provider
is linked or executed in this campaign.

The original counts retain their meanings: 368 activation entries, 560
controlled terminal calls (368 IDT and 192 TSS), 16 successful RSP captures,
352 activation refusals and 184 repeated-root calls. The 16 genuine observer
entries are reported separately, for 384 total native function entries. Full
activation and runtime payload comparisons, both roots' guards, original
compiler/object identities and loaded native text checks remain mandatory.
This host campaign does not execute either privileged terminal or a guest.

## Reproduction

Use the existing released bootcall compiler and the original locked compiler
dependencies. The runtime builder requires `--bootcall-compiler-dir` alongside
its existing compiler arguments. The standalone component can be rebuilt with:

```sh
python3 -B tests/disk_init_activation_start_build_support.py \
  --bootcall-compiler-dir build/bootcall-compiler \
  --kernel-compiler-dir build/kernel-compiler \
  --output build/disk-init-activation-start-component
```

The current transport also requires a separately built and authenticated boot
observer component. Use the original released disjoint and core compilers:

```sh
python3 -B tests/disk_init_boot_observe_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/disjoint-compiler \
  --output build/disk-init-boot-observe-component
python3 -B tests/test_disk_init_activation_start_transport.py \
  --native-report build/disk-init-activation-start-component/report.json \
  --boot-observe-report build/disk-init-boot-observe-component/report.json \
  --output build/disk-init-activation-start-transport
```

The existing `test-disk-init-activation-start-transport` Make target resolves
both component reports from the current authenticated runtime image.

The native runtime layer exposes `build`, `verify_build`,
`read_preserved_runtime`, `bootcall_inputs`, `activation_start_text_binding` and
`linked_binding` for the production builder and focused tests. Runtime source
freeze, a fresh complete build, stack and binding controls, transport execution,
and guest qualification remain distinct steps with separately retained reports.
