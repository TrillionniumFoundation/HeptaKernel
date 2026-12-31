# Complete bound-context static proof evidence

This capsule preserves both actual capacity proofs, all four original compiler invocations and byte streams, both original objects, every project source and selected original reader/Analyzer input, the sealed link outputs, full disassembly, all 17 final data-only control inputs and outputs, and the initial setup/harness failures.

Actual two-object maximum invocation is 12,544 bytes. The unchanged 3× + 4,096 policy requires 41,728 bytes. Both candidates 65,536 and 262,144 return STATIC_STACK_PASS with exit 0. The canonical provider's independent invocation is 6,512 bytes and requires 23,632 bytes. Their bounds are not summed.

Complete coverage is 22 functions, 9,708 native instructions and 326 direct call sites. The one additional decoded instruction is an exact inter-object 90 NOP. Both exports and the sole external rel32 are bound. No native instruction is unreachable from the union.

## Restore every member and mode

    python3 -I -S -B restore.py --output /absolute/fresh/restored

The restorer verifies the whole index, every archive part, the complete archive, every regular member and its complete byte/mode readback. Restored objects and tool snapshots remain files; the restorer does not execute them. Restoration is not a new numerical analysis.

## Repeat the static analysis using restored original evidence

    python3 -I -S -B /absolute/fresh/restored/source/tools/check_disk_init_exec_bound_context_static_v1.py \
      --compile-evidence /absolute/fresh/restored/compile \
      --output /absolute/another-fresh/proof-262144 \
      --candidate-bytes 262144

Use a separate fresh output for candidate 65536. The CLI uses an available Python runtime and installed ld/objdump; their actual identities and new outputs are recorded. The archive contains original executable byte snapshots but does not claim a hermetic host OS, shared libraries or Python standard library.

No original compiler rerun, generated library loading, subject execution, guest, physical transport or kernel budget change is involved. Every invalid CLI input control fails before linkage. The five mutated ELF reader controls use pure readonly byte readers. A deliberately insufficient candidate produces MARGIN_INSUFFICIENT rather than hiding an input failure.

The canonical provider is called once first. This graph is the readonly six-frame context observation, separate from the 21-object pathname graph and the new joint eight-frame owner. Exclusive stable roots, the original unique lease, surrounding caller frames, real handoff/terminal, exception/IRQ/NMI stack and runtime adoption remain separate obligations. UD2 debt is counted through each trap instruction, not through actual exception delivery. runtime_qualified and default_runtime_adopted remain false.

See docs/exec-bound-context-static-proof-v1.md for all function bounds, both complete public-entry chains, exact source/object identities, controls and limitations. The complete reports retain all equal maximizing call sites.
