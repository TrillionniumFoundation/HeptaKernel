# Native HIA fault-control capture

The frozen `disk_init_fault_controls.hepta` candidate now has reproducible native
compilation and an executed component campaign. Its three-argument `f0` export
is renamed to `native_disk_init_fault_controls` in a real ELF object. The helper
validates the original 16 KiB fault-stack geometry, reads CR4, CR0, CR3 and CR2,
and writes the 32-byte control prefix before the existing fault publisher.

## Executed component results

The locked kernel compiler was validated before and after the campaign. Two
empty-PATH compilations produced identical 2,672-byte objects. Applying the
public symbol alias preserved the complete 2,020-byte native text and left no
undefined symbols.

| Check | Actual result |
| --- | --- |
| Original numeric-refusal fixture | 125 native returns, all full-width `-22` |
| Mapped-buffer refusal | One native return; entire buffer unchanged |
| PC and Q35 CPL0 capture | 66 calls per machine, 132 total |
| Positive native calls | 258 total, including the 126 host refusals |
| CR2 values | Zero, all ones and all 64 individual bits |
| Other control words | Compared with the actual CR0, CR3 and CR4 |
| Preserved memory | Original 176-byte frame, 64-byte stack-bottom guard and adjacent allocations |
| Compiled missing-store controls | PC and Q35 both rejected the changed object |
| Compiled always-success control | Host refusal observer rejected its return |

The positive matrix has two guest boots. Its two missing-store boots are
separate controls. The isolated assembly observer provides startup, stimulus
and comparisons; the target capture is executed by the compiled HIA helper.

## Machine-code stack validation

The additive checker in `tools/check_disk_init_fault_controls_stack.py` keeps
the existing checker and stack policy byte-identical. It binds the complete
103-byte candidate fault prefix, successful publication, ordinary refusal and
the exact release of the 32-byte temporary prefix in both ELF formats.

The actual helper has a 1,776-byte internal frame and a 112-byte scalar wrapper.
The original machine analyzer traverses 374 instructions in two functions and
finds a 1,912-byte transitive function bound. Including the original capture
and CALL return address gives a 2,128-byte helper-path peak. The complete
runtime must still compose this with the publisher and final stop path under
the unchanged `3 * peak + 4096` policy and 16,384-byte fault-stack capacity.

The source/assembler regression suite checks 309 single-byte prefix corruptions,
28 symbol changes, helper-frame damage and separate baseline/candidate source
roots. These checks execute no fixture image. The source-root regression also
protects the original verifier when a new candidate imports it from a retained
baseline checkout.

## Reproduce

The compiler directory must contain the original qualified kernel compiler.
Use a fresh native output directory; the campaign preserves failed attempts.

```sh
make -f Makefile -f tools/disk_init_fault_controls_native.mk \
  test-disk-init-fault-controls-native \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/qualified/kernel-compiler \
  FAULT_CONTROLS_NATIVE_OUT=/absolute/fresh/native-campaign

make -f Makefile -f tools/disk_init_fault_controls_native.mk \
  test-disk-init-fault-controls-stack \
  test-disk-init-fault-controls-saved \
  FAULT_CONTROLS_NATIVE_OUT=/absolute/fresh/native-campaign
```

`test-disk-init-fault-controls-saved-controls` requires a separate fresh
`FAULT_CONTROLS_SAVED_CONTROLS_OUT`. Its eight corruption controls cover removed
or unlisted artifacts, wrong and duplicate native refusals, wrong guest output,
the wrong machine, an incomplete PC/Q35 matrix and a false control result.
The saved reader binds compiler outputs, actual refusal observations, machine
commands, debug output and loaded-image identities. Saved checking adds zero
native calls or boots.

The complete successful component evidence and source/stack checks are retained
under [the qualification directory](../validation/native-fault-controls-20261226/).
The preceding source-only checkpoint remains an immutable source result. This
component qualification is separate from architectural exception entry through
the complete runtime, four whole-image stack proofs and default-image adoption.
