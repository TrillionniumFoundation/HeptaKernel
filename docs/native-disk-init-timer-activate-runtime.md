# Explicit runtime102 timer activation candidate

This candidate adds the existing `native_disk_init_timer_activate` HIA owner
to the exact runtime101 native inventory. It preserves all 101 predecessor
objects and links one new caller as object 101 (102 objects total). It does
not select a new default image, qualify a complete Linux kernel, or change
the runtime101 image builder, guest observers, stack policy or source files.

## Native owner and producer

`tests/disk_init_timer_activate_runtime_build_support.py` builds the complete
predecessor with its original thirteen producer arguments, then builds the
timer component with the released `hepta.hia.program.timercall.v1` compiler
and the same original kernel compiler. The fourteenth producer argument is
`--timercall-compiler-dir`. No alternate producer or candidate-lock fallback
is accepted by the existing component validator.

The original `timer.standalone.timer_start` row must equal the predecessor's
top-level `standalone.timer_start` row. The builder binds its inventory
position, named object digest, raw object identity, unchanged canonical
source, compiler identity and qualification. The component's independently
rebuilt provider must match both original raw and named object bytes. The
runtime inventory includes only the retained provider and the new caller;
it does not append the duplicate provider compiled for the component check.

The original report is retained as an exact path/length/SHA256-bound JSON
file under `import-start-runtime/report.json`. Saved verification runs the
unchanged runtime101 verifier and all preceding verifiers, then repeats the
new component, producer, source-snapshot, provider, ordered-inventory and
component-stack checks. The predecessor's ordinary graph sizes are unchanged.

```sh
python3 -I -S -B tools/build_disk_init_timer_activate_native.py \
  --core-compiler "$CORE" \
  --kernel-compiler-dir "$KERNEL" \
  --views-compiler-dir "$VIEWS" \
  --subviews-compiler-dir "$SUBVIEWS" \
  --disjoint-compiler-dir "$DISJOINT" \
  --capture-compiler-dir "$CAPTURE" \
  --user-frame-compiler-dir "$FRAME" \
  --irq-compiler-dir "$IRQ" \
  --vm-views-compiler-dir "$VM_VIEWS" \
  --user-views-compiler-dir "$USER_VIEWS" \
  --anoncall-compiler-dir "$ANONCALL" \
  --bootcall-compiler-dir "$BOOTCALL" \
  --compact-compiler-dir "$COMPACT" \
  --timercall-compiler-dir "$TIMERCALL" \
  --output /tmp/runtime102-native

python3 -I -S -B tools/build_disk_init_timer_activate_native.py \
  --verify-only /tmp/runtime102-native/report.json
```

The builder's `link_native()` entry point seals all 102 original objects,
links the supplied assembly object, converts the loader image to ELF32 and
binds the complete text of all 102 objects in both images. This is a native
link binding. A complete runtime image builder and its four stack/guest
qualification gates remain required before production qualification. The
explicit image builder and guest entry are now described in
`docs/native-disk-init-timer-activate-image.md`; their presence does not claim
that the actual full-image or guest gates have passed.

## Exact assembly change

`arch/x86_64/disk_init_timer_activate_boot.S` is a separately named candidate.
The derivation in `tools/disk_init_timer_activate_layout.py` authenticates
runtime101 assembly SHA256
`01cd5f33da2e2be48256c14209d9a6e63e17babb39ec76375b967d1bac8c265a`
and permits precisely one reversible source replacement:

1. The timer-count boot observer call is removed.
2. The direct assembly timer-start call is removed.
3. The timer-status boot observer call is removed.
4. One HIA coordinator call takes their place.

The resulting assembly has 31 call sites, compared with 33 before. The
remaining boot-observation call sites are the original memory-RSP capture
and loader-alias count/status sites. The three boot-progress calls and the
descriptor owner's two existing observation boundaries remain bound.

| Machine argument | Bound value |
| --- | --- |
| RDI | Original `timer_start_state` address |
| RSI | Exactly 16 bytes |
| RDX | Original `irq_state` address, 256 bytes and 16-byte alignment |
| RCX | Original `gs_descriptor` address, the 32-byte prefix of `user_context` |
| R8 | Original `irq_top`, above the separate 262144-byte IRQ stack |

The full-width zero-status guard after syscall setup must immediately precede
the arguments. The coordinator's full-width zero-status guard must immediately
precede the event-11 enter-progress arguments. The original HIA coordinator
increments the wrapping observation count just before the one original
terminal call, retains the old status until the terminal returns, and then
publishes and returns its full 64-bit status. Single-BSP execution with IF
clear remains a required runtime precondition; the 16-byte shape check does
not establish physical authority by itself.

## Storage and image bindings

The candidate adds no resident root and changes no storage source. Actual
ELF object comparisons require every original `.data`, `.bss`, `.rodata` and
absolute storage symbol to retain its section-relative offset, type, size
and visibility. All storage section sizes, alignments, file-backed bytes and
storage relocation destinations remain identical.

The linked-image comparison is independent of source text. In both ELF64
and ELF32 it requires every writable storage symbol and all four stack
boundaries to retain their absolute addresses. Read-only roots retain
section-relative layout and are bound at their actual linked addresses.
The timer state, 16-byte observation and descriptor prefix must have unique
writable, identity-addressed PT_LOAD owners, pairwise disjoint intervals,
and no overlap with any of the four active stacks. The separate observation
root remains immediately after the full timer state and immediately before
`pmm_init_state`.

`tests/disk_init_timer_activate_transport_binding.py` contains explicit new
timer, remaining-observation and enter-progress binders. It does not reuse
the old three-call timer binder on the new image or preserve misleading old
timer labels. The old binder is used only on the comparison image.

## Contract-ten metadata

The new caller contributes the sole `.hia.tabi` section: 672 original bytes,
magic `HIATMW01`, contract 10, two records and exactly one imported call.
`tests/disk_init_timercall_runtime_binding.py` rereads the ordered complete
object inventory, rejects every unaccounted contributor, validates the
authored signatures with the existing contract observer, and binds all
metadata bytes in both final ELF views. It checks section type, flags,
alignment and exact length, all public symbol fields, the complete caller
text with only the declared rel32 relocation, and the whole original timer
provider text.

The predecessor's complete `.hia.abi` and `.hia.babi` aggregate bindings run
over the extended inventory. `.hia.babi` remains three blocks, 2656 bytes,
eight records and five imported calls. Object 101 has no ordinary ABI and
adds no ordinary closed graph. These checks do not claim a mixed-profile
native prelink gate.

## Local evidence for this implementation batch

The following commands were run against the added code. All subject entry
and guest execution counts are zero.

```sh
python3 -I -S -B tests/test_disk_init_timer_activate_image_layout.py \
  --output /tmp/heptakernel-8a1b-runtime102-layout-1

python3 -I -S -B tests/test_disk_init_timercall_runtime_metadata.py \
  --timercall-compiler-dir /tmp/heptakernel-8a1b-timercall/recovered/release \
  --output /tmp/heptakernel-8a1b-runtime102-metadata-1
```

The layout run passed real ELF64/ELF32 checks with explicitly unexecuted
symbol stubs: 31 call sites, 25 unchanged inherited boundary binders, new
timer/progress/observation bindings, physical storage comparison, and 31
rejected source, register, pointer, length, status-guard, segment and old-label
controls. Stubs establish only assembly/layout behavior; they do not qualify
native objects or runtime stacks.

The metadata run used the fully revalidated released timer-call compiler
SHA256 `04a20a8b458e8ce7fff5e1b87dc2adc4fd26998c024c3a2d656e6a0b509f4759`.
Two fresh empty-PATH caller compilations reproduced object SHA256
`210db95c1b08bd8906638c4cd20760285d68d0f5f392c0fbef8b612e21956cac`.
The original provider was read from that release's retained real-terminal
qualification: named object SHA256
`59ceac9cdeb1c7e48ed3efff83c00f6e3fcef3891c25304e610b8b66bf28ba80` and
raw object SHA256
`cb1f690ce0d4af733974e646bc71da2642934d25ea066118b2d7106596124f81`.
Its canonical source, repeated compilation bytes and exact public-symbol-only
adaptation were rechecked. No kernel compiler was run in this local test.

The real two-object images passed all metadata and complete native-text
bindings in ELF64 and ELF32, with 51 rejected metadata/header/symbol/text/
inventory controls. The existing stack analyzer measured 5576 bytes for
the caller including the original provider's reachable calls. With the
unchanged external return allowance and policy, `3 * (5576 + 8) + 4096` is
20848 bytes against 65536. This is a standalone component proof; it does not
include the actual runtime caller debt or substitute for any of the four
whole-image stack proofs.

## Remaining qualification gates

A fresh complete runtime102 native build, its saved-report reread, final
same-build runtime101/runtime102 image comparison, all four existing stack
proofs and the original guest oracle campaign have not been run by this
local batch. The native/image/guest flags remain false where those results
are unavailable. The default runtime101 builder, its limits and the
`full_linux_acceptance: HOLD` conclusion are unchanged.
