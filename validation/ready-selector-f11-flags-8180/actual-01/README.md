# Complete fixed f11 CF/ZF analysis: actual observation 01

The previously reviewed 6118 core and 34bd observer were invoked exactly once under the unchanged 1c666 recipe. The original tool terminal is `f8827f`, exit 0, with no session. The complete stdout is 1,013 bytes; stderr is empty, and the saved read observed no failure marker.

The observed status is `ALL_COMPLETE_F11_CF_ZF_READS_MUST_DEFINED`, with passed=true. All 25 CF/ZF reads at 23 instruction sites have only defined origins on the conservative saved-data CFG. This is a flag-definition relation over fixed records, not execution of the machine code or a proof of flag values.

## Actual complete scope

The analysis binds all 334 f11 instructions / 1,919 bytes and reconstructs all 344 CFG edges, including 334 normal internal edges and the three RET / seven UD2 endpoints. All 334 rows are structurally reachable in that conservative graph.

The forward fixed point took 341 work steps. Each final dataflow equation was checked, and each of the 25 consumer-origin sets was independently reconstructed backward. The full report contains 136 origin tokens, all per-instruction incoming/outgoing states, exact writer offsets, predecessor contributions, and origin witnesses. The consumer records are at `function.consumers`.

All six shifts retain zero, one, and multiple-bit count classes. Zero-count paths preserve their incoming flag origins. The CAS normal fallthrough does not carry incoming flag facts across the primitive: all six arithmetic flags are treated as unconstrained, with unknown origins for the tracked CF/ZF pair. Its subsequent consumers require fresh writers. No HIA guard, value range, or branch-feasibility filter was used to remove these CFG paths.

The seven finite refusal controls reject altered CMP/shift/SETBE metadata, a malformed short-JE target, a defined-plus-unknown join, an unknown zero-count shift path, and a post-CAS flag read lacking a fresh writer. These controls operate on saved metadata and abstract origin sets; no target instruction is executed.

## Conditions and exclusions

The full normal-flow premises remain in force: entry is at the fixed f11 entry, the fixed code and admitted flag rules apply, each modeled step completes normally, and asynchronous actors do not change the modeled flags or control path. CAS and MFENCE fallthroughs are conditional on their normal completion and grant no memory or ordering qualification.

The result does not compute numerical CF/ZF values, prove branch feasibility, equate HIA values with machine values, prove memory permissions, validate a return target, establish atomicity or fence ordering, or qualify a complete caller, scheduler, SMP implementation, or kernel. The complementary pre-atomic relation and any future tail composition require their own explicit evidence and conditions.

## Original evidence and custody

The original launch used a cleared environment, a 384-MiB Node old-space limit, a 60-second TERM limit and five-second KILL grace. The original cold preparation supplies eight mode-0600 files / 1,250,071 bytes. The complete result records all eight whole source/input/self postreads equal.

The full 431,519-byte result is included directly as `flags-report.json`, Git blob `8bf0cd9dbf53a626ad70973cf3d527f12a661db0`. Its SHA-256 is `fce5680ba072d25e1fff16d59969ebeabddc2541be4e478f95b8c7bd7b54420d`. The original terminal, whole stdout/stderr, preparation reference, exact recipe, and fixed source identities are retained without changing any earlier source-only record.

A new data-only archiver completed once as `31afb5`, exit 0. Its complete archive preserves 15 files / 1,739,473 bytes, including every actual input and source, the raw result, streams, original execution, unchanged recipe, and cold preparation records. The 105,301-byte gzip has SHA-256 `e369f14083d8be1dc3208f011480de4107e1353db564e9c2f1cb8f6964e863c4` and is preserved in three Base64 parts. Every original, tar member, gzip round trip and Base64 part was completely reread and compared.

Saved-data transport records deduplicate their complete output explicitly. Raw-report slice outputs are exact ASCII byte ranges of the full report leaf; part-transfer outputs are the corresponding unchanged Base64 leaves. No original output is reconstructed from a summary.

## Execution scope

This packet adds one new pure-data flags analysis. It adds no old decoder, old flags checker, HIA evaluator, proof invocation, compiler, target or CPU emulation, guest, or Git ref update. ROOT remains the sole ref writer.
