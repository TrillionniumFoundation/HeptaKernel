# Dynamic readonly Linux bitmap relations: native qualification

Date: 2026-12-30. Host generation: `recovered-local-2026-12-30-generation-2`.

Equality, intersection, subset and OR equality passed original-tool build, native observation comparison and separately audited saved replay. All 128 bound inputs, totaling 1,473,299 bytes, remained unchanged from the first build through retention. The result is component qualification. Default runtime adoption and full Linux acceptance remain **HOLD**.

## Actual execution

| Observation | Actual result |
|---|---:|
| HIA attempts / returns | 7,711 / 7,711 |
| Correct HIA calls | 7,703 |
| Deliberately incorrect HIA calls | 8 |
| Original-C attempts / returns | 4,297 / 4,297 |
| FFI attempt and return events | 24,016 |
| Ordinary-process HIA / C calls | 5,726 / 4,163 |
| Protected-worker HIA / C calls | 1,985 / 134 |
| Raw-null HIA metadata calls | 1,482 |
| Raw-null original-C calls | 0 |
| Retained calls / transitions / caller byte assignments | 14 / 13 / 5 |
| Actual 1 MiB HIA / C calls | 8 / 8 |
| Correct plus wrong compiled modules | 9 |
| Original compiler attempts / completed processes | 27 / 27 |
| Original compiled prelink gate calls | 9 |
| Complete export stack proofs | 36 |
| Saved observation corruptions rejected | 56 |
| Audited saved decoder subprocesses | 27 |
| New replay target/compiler/library/guest executions | 0 |

All 4,297 actual C returns are bool8: **2,297 true and 2,000 false**. `ctypes.c_bool` retains exact Python booleans; HIA returns unsigned integer words. Both record and FFI-event verifiers reject bool/integer substitutions even when Python considers their values equal. Every actual target call is journaled before entry and after return.

The finite native catalog consists of 5,704 ordinary isolated, 503 allocated protected, 1,482 raw, 14 retained and eight wrong-subject calls. Three complete byte-pair domains and four-bit triples are separate independent model-test evidence and are not counted as native observations.

## Captured readonly geometry

Every HIA/C side has one complete readonly pool. Left, right and applicable third slices preserve their actual offsets and pointer differences in that same owner. Binary exports use four HIA words and three C arguments; `or_equal` uses five HIA words and four C arguments. Unused third offsets on binary operations are never converted into pointers or FFI arguments.

Normalized unsigned-32 count has no policy cap. Nonzero admission requires each complete-word extent, `8 * ceil(nbits / 64)`, using promoted arithmetic. Its maximum is 536,870,912 bytes. Offset bounds are checked before subtracting to test the remaining extent. Normalized zero ignores offsets and performs no memory access, returning true for equal/subset/OR equality and false for intersects. Raw controls invoke null pointers only for this no-access path or metadata refusal. Declared synthetic extents do not stand in for resident arrays.

Eight positive cases actually use 1 MiB input slices, two for each predicate, with complete owner bytes observed. All final 63 unsigned-32 counts with empty protected captures refuse. No larger resident-array execution is claimed.

Whole-owner C projection aligns the effective left pointer, and every used offset must remain in the capture and be divisible by eight, even for zero-count C calls. C skips occur before deriving an illegal pointer, with `argv=None`, `value=None` and no FFI events. There are 3,592 actual aligned C projections. HIA's zero-offset exemption remains broader.

There are 287 HIA / 247 C observations with at least one exact readonly alias pair, and 180 HIA / 26 C observations with at least one partial alias pair. With three views, one call can meet both classifications; these counters must not be summed as a count of distinct alias calls.

Both physical owners, including guard spans, remain disjoint. Complete prefixes, logical bytes, unused pool areas, alignment bytes, suffix canaries and allocation metadata are compared around every call. The entire before/after owner descriptions and bytes are identical. Protected mappings are readonly. For 134 protected C calls, required left/right/third ends meet real guards 56 / 108 / 40 times respectively; all used ends meet guards together 56 times. The third counter applies only to ternary calls. These are per-view physical positions, not inferred load-order equivalence.

The retained sequence preserves exact allocation generations and addresses over 14 calls. Thirteen previous-after → caller-update → next-before transitions and five caller assignments are independently reconstructed on both sides, including skipped-C snapshots, refusals, zero counts, high carriers, alias changes and updates beyond a smaller captured view. Targets never modify the pool.

## Original source and tools

Correct export stack requirements are equal 11,344, intersects 11,344, subset 11,440 and OR equality 12,544 bytes. Across all nine modules and 36 export proofs, the maximum is **12,928 bytes**, below the unchanged 65,536-byte policy. Every module is compiled twice by the original subject compiler and admitted by an original compiled gate. Exact compiler-attempt audit events bind executable, argv and variant separately from completed-module counts.

The dedicated original-C lock pins Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, 38 complete original files, 19 unchanged regions totaling 4,166 bytes, and nine original function definitions. The exact original scalar `memcmp` is retained as an inline dependency; runtime-count equality takes `__bitmap_equal` because the constant-count condition is false in this profile. No original function is replaced by a model.

The reference-only closure has 89 inputs. The preliminary pair and the final campaign's own fresh pair each have two byte-identical C compilations, exactly four bool8 exports, no undefined imports, no `DT_NEEDED`, and exact dependency outputs. There are four actual C compile invocations and seven GCC driver processes per pair. Full source regions, original files, controlled commands/environments, tool identities, complete libraries and ELF observations are retained. Preliminary results are not the campaign proof.

The eight actual wrong modules cover old capture/count caps, narrowed right/third offsets, unmasked tail bits, reversed subset, AND used for OR equality and inverted intersection. Safe distinguishing witnesses run after all original structural checks. Original C always uses the correct original and correct eligibility, independent of the deliberately wrong HIA expectation.

## Verification and retention

The saved verifier rejects 48 ordinary and eight raw corruptions: actual scalar/bool types, left/right/third/unused/padding bytes, canaries, pointer deltas and arity, full operands, skipped C markers, refusal writes, physical overlap, loaded text, retained state and typed FFI events. These checks add no target execution.

Saved replay permits only the fixed trusted decoder over full immutable HIA text. Nine libraries verified at top level and in both parts produce 27 decoder subprocesses, zero rejections, completed scope and an inactive final guard. First-line guards prohibit target library load and native entry during replay. Complete source/tool/runtime identities, same-build/reference part bindings, exact campaign paths and protected child command/streams/timeout/exit/process-group stop are retained.

The final source/model/transport preflight passed 38 Python syntax checks, six actual shell-syntax processes, 1,218 real allocation/readonly/guard transport probes and 18 explicitly synthetic event checks (eight accepted, ten rejected), with zero HIA/C target or compiler execution. Independent model/provenance tests passed 15 and 11 tests respectively. Model tests include two real hash-seed child processes. Dedicated push/PR filters each contain exactly 128 source paths plus the fixed compiler-capsule glob, with no broad source/test/tool globs or unrelated Make/README dependencies.

An independent reader-preparation script initially rejected the legitimate saved-control name `raw-binary-arity` with an overly broad source-string guard. That failure preceded writing its final reader, launching a reader or invoking any subject/compiler. The failed and corrected creation scripts, exact historical terminal summary and surrounding preparation inputs are retained. This source-preparation event is separate from the successful original-tool/native/replay campaign; no qualification input was changed for it.

`raw-evidence.tar.xz` is **5,580,988 bytes**, SHA-256 **`7521249dd7e0823a49fa1305b2f147600d1be2c1310fc8e326888d1b3e6a4122`**, and contains **1,201 regular members / 36,677,827 logical bytes**. Every member is size/hash/mode bound in `manifest.json`, then read back and compared with the original live file. The archive retains complete builds, native/protected/replay observations, original C pairs, source/tool snapshots, preflights, preparation history, independent full-record readback and recovery checkpoints. Final independent archive receipts and root review stay outside the archive so they can bind its completed bytes.

The original compiler capsule SHA-256 is `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`; all 455 restored members and restoration receipt are included. Explicit absolute host/compiler/runtime paths remain part of verification. Complete retention is not a fresh-location self-contained restoration claim. No guest/default adoption, instruction-level demand-order equivalence, concurrency equivalence, compile-time constant specialization or universal physical-size coverage is claimed.
