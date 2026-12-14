# First compilation of the HIA TLS hardware snapshot

Exact source: `8a23c36ea009f0448a3a43667c3c325f79caa5f3`.
This checkpoint records two actual invocations of the qualified 912,902-byte
kernel-buffer compiler with an empty PATH. Both produce the same 2,936-byte
ELF object, SHA-256
`5f64b0c3d229a35bcdf570f6c0234451af0b9ebea0cf318dea1819b35acb1eb1`.

The structural observer confirms one export, a two-register-word mutbuf input,
u64 result, effects28, contract7, the complete 352-byte metadata section,
zero imports and zero relocations. The linked library preserves all 1,836
text bytes and the whole metadata section without rewriting instructions.

The original stack checker observes 2,040 bytes below the export entry, plus
8 caller-return bytes. The unchanged threefold margin and 4,096-byte reserve
require **10,240/65,536 bytes**. This is the standalone static call-graph bound;
it does not establish caller identity or complete runtime callback stacks.

[Report](report.json), [inventory](archive-manifest.json) and
[round-trip readback](archive-readback.json) preserve exact source, compiler,
linker, decoder and supporting-file identities. The [complete archive](complete-evidence.tar.xz)
contains all 14 original files plus its manifest: both compiler inputs,
stdout/stderr, exact object and library, source/ABI, compilation script,
link logs and report. Every member was compared with the original local file.
The qualified compiler itself is retained in the separate kernel-buffer archive.

**Zero snapshot subject calls, zero privileged subject calls and zero guest
executions** occurred here. The library was linked and decoded; the snapshot
export was not loaded or called. The normal CPL0 fixture, actual hardware-field
comparison, IF/DF refusal behavior and complete consumer authority remain pending.
The original ABI remains an authored draft; this later compilation evidence does
not silently rewrite its historical source-stage claims.

The build-support script subsequently added at `9a2c758698fba51585fc7f47cfef8c91fe8bc2d8`
is not the script used for this first observation; its independent run requires
its own receipt. This profile is separate from the ordinary prelink gate.
No mixed-profile composition, default arch_prctl(158), task-switch authority or
whole-kernel qualification is established. Full Linux acceptance is **HOLD**.
