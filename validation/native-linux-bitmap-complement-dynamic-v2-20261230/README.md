# Dynamic Linux bitmap complement: native qualification

Date: 2026-12-30. Host generation: `recovered-local-2026-12-30-generation-2`.

Distinct-owner and in-place complement passed original-tool build, complete native observation comparison and separately audited saved replay. All 114 final bound inputs, totaling 1,314,194 bytes, remained unchanged from the first build through retention. This is component qualification. Default runtime adoption is false and full Linux acceptance remains **HOLD**.

## Actual execution

| Observation | Actual result |
|---|---:|
| HIA attempts / returns | 7,367 / 7,367 |
| Correct HIA calls | 7,359 |
| Deliberately incorrect HIA calls | 8 |
| Original-C attempts / returns | 6,174 / 6,174 |
| Actual void C results retained as `None` | 6,174 |
| FFI attempt and return events | 27,082 |
| Ordinary-process HIA / C calls | 6,370 / 6,133 |
| Protected-worker HIA / C calls | 997 / 41 |
| Raw-null HIA metadata calls | 791 |
| Raw-null original-C calls | 0 |
| Retained calls / transitions / caller byte assignments | 14 / 13 / 5 |
| Actual 1 MiB HIA / C calls | 4 / 4 |
| Correct plus wrong compiled modules | 9 |
| Original compiler attempts / completed processes | 27 / 27 |
| Original compiled prelink gate calls | 9 |
| Complete export stack proofs | 18 |
| Saved observation corruptions rejected | 49 |
| Audited saved decoder subprocesses | 27 |
| New replay target/compiler/library/guest executions | 0 |

The actual catalog contains 6,348 ordinary isolated, 206 allocated protected, 791 raw, fourteen retained and eight wrong-subject calls. It includes all 256 byte values at seven selected counts for both operations. Every target call has a pre-entry attempt and post-return event; no successful HIA status is substituted for the C function's actual `void` return.

## Active pointers and complete-word effects

Distinct-owner HIA has five physical words: source pointer/length, destination pointer/length and the full raw count. Its C wrapper receives destination, source and normalized `uint32` count in that order. In-place HIA has three words: destination pointer/length and raw count. Its C wrapper receives only destination and normalized count. Both original C exports return `void`; their Python result is exactly `None`.

The in-place wrapper source binds an exact call to the original `bitmap_complement(dst, dst, nbits)`. There is only one observed C pointer argument. The internal alias is a source-bound fact, not a claim that two equal FFI pointer arguments were observed. The frozen reference helper binds that wrapper; the dedicated source lock binds the original definitions and profile.

Every allocated case still retains two complete roots on each side. Root 0 is the destination. Root 1 is the source for distinct-owner calls and a fully observed spectator for in-place calls. The spectator never enters an in-place HIA or C argument list and cannot constrain its admission. Actual in-place calls number 3,629 HIA / 3,105 C. Allocated observations of the unused source number 3,285 HIA / 3,105 C.

Count normalization uses the low unsigned 32 bits, with no policy cap. Complete-word extent is `8 * ceil(uint32(nbits) / 64)` using 64-bit promotion before addition. The last 63 unsigned counts each require 536,870,912 bytes. They do not wrap to zero. The campaign records 538 correct-subject refusals in that high-count range. Only a normalized zero count has zero required bytes; 256 raw calls take that admitted no-access path. Remaining raw controls are extent refusals. No raw C call is made.

The complete active extent is admitted before any target access. Distinct-owner complement checks both active captures; in-place complement checks only its destination. Insufficient extent returns HIA `-EINVAL` in its full unsigned word and leaves every byte unchanged. Success returns zero. All bytes in all admitted complete words are inverted, including logical padding bits in the final word. Bytes beyond the complete-word extent remain unchanged.

Four successful cases actually use 1 MiB extents, two for each interface, and retain full eight-byte destination/source tails. Synthetic maximum lengths are metadata controls, not resident arrays. This campaign does not execute a resident 512 MiB case.

## Ownership, alignment and retained state

The two complete HIA owners are disjoint. The two complete C owners are disjoint from each other and from both HIA owners, including canaries and guard spans. The verifier binds actual base/body addresses, captured view positions, allocation generations, every logical byte, alignment padding and surrounding canaries.

Original C's active `unsigned long *` views are aligned to eight bytes by projecting each full owner with up to seven additional bytes. HIA byte views keep their original alignment. There are 5,734 actual aligned C projections. For in-place C only the destination is active; the separately retained source remains outside the ABI.

The protected child has writable destination and read-only source/spectator mappings. All 41 C calls have every active required end at a true guard boundary. Destination/source required-end contacts are 41 / 14; the source count applies only to distinct-owner calls. The measured all-active count is 41. The verifier uses real logical offsets and padding when calculating these contacts rather than assuming every aligned allocation ends at its logical guard.

Fourteen calls reuse their actual owners in one retained sequence. Thirteen after → caller-update → before transitions and five explicit byte assignments are checked on both sides. The sequence includes successive in-place complements, mixed distinct/in-place operations, different active extents, high count carriers, zero and refusals. The C expected after-image is calculated from C's own saved before-image, retaining its own destination history, tails and skipped-call state. The spectator is also checked through every caller update and target call.

## Exact original code and complete HIA tools

Correct HIA export stack requirements are 8,608 bytes for distinct-owner complement and 8,032 bytes for in-place complement. Across all nine modules and eighteen complete export proofs, the maximum is **8,752 bytes**, below the unchanged 65,536-byte stack policy. Each module is compiled twice by the original subject compiler and admitted by the original compiled gate. A separate audit journal binds every compiler attempt to its executable, arguments and variant; attempted processes are distinct from completed-module counts.

The original C lock pins Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, 24 complete original files, ten unchanged regions totaling 986 bytes, and the original inline/generic complement definitions. The bridge preserves the full-word implementation and promoted `BITS_TO_LONGS` arithmetic. Original function bodies are not replaced by a Python model.

The reference-only closure has 75 inputs. The preliminary pair and the campaign's own fresh pair each produce byte-identical libraries, exactly two declared exports, no undefined imports, no `DT_NEEDED` and the expected actual dependency outputs. Each pair uses two C compilations and seven GCC driver processes including metadata queries. Thus four actual C compilations are retained across both pairs. The 13,528-byte reference library has SHA-256 `a7e2948c8165dac9c68c3cb33033f13ba3b76f4d19a927fda10a91a25e2d0ae7`. Preliminary results remain separate from campaign proof.

The eight real wrong subjects cover old capture and count caps, 32-bit size wrap, byte rounding instead of word rounding, an omitted last byte, copying instead of inversion, clearing in place and a success return of one. Their witnesses are safe and nontrapping. Actual original C always uses the correct original implementation and correct admission even when HIA intentionally runs a wrong subject.

## Saved verification and preparation history

Saved verification rejects 38 ordinary and eleven raw observation corruptions. These include status and `void` type changes, complete source/destination/spectator bytes, padding and tails, canaries, pointer alignment and order, full count words, metadata refusal, cross-side overlap, sealed text, retained state and FFI events. In-place controls reject an extra fabricated source argument, a changed previous destination byte, changed arity and changed target pointers. Corrupted pointers are never executed.

Audited replay allows only the fixed trusted static decoder over bound immutable HIA text. Nine modules verified at campaign level and in both parts yield 27 decoder subprocesses. The audit finishes inactive with a completed scope and zero rejected attempts. First-line guards reject target library load and native entry. Complete source/tool/runtime bindings, exact campaign-local report paths, same-build/reference parts and the protected child's command, streams, timeout, successful exit and process-group stop are checked.

The first transport preflight passed 38 Python syntax checks, six actual shell syntax processes, 1,665 real allocation/argument/guard transport probes, fourteen explicitly synthetic event checks and two synthetic independent-C-before projections. Its event checks accepted six correctly typed streams and rejected eight changed streams. A Python stand-in verified the compiler-attempt observer without running a compiler. No HIA/C target or compiler was executed in that preflight. Independent model and C provenance suites passed fourteen and ten tests respectively; model checks include two actual hash-seed child processes.

Peer review then corrected one documentation attribution sentence: the frozen helper binds the wrapper bytes, while the dedicated lock binds the original dependencies. The final file-only preflight proves this is the only change among the 114 input paths, retains both exact documentation versions and creates final source snapshots. The driver and workflow did not change. All final 114 inputs were fixed before the first HIA compilation. Exact push/PR workflow filters contain those 114 paths and the compiler-capsule glob, with no unrelated Make/README inputs or broad source/test/tool globs.

An independent reader model preflight initially compared a catalog-content hash with a Python source-file hash. Its failed r1 command, source snapshot and output are retained. The corrected r2 preflight distinguishes those identities and passes the full independent model checks. This occurred outside the frozen qualification inputs and did not change any HIA/C source, execute an extra target or constitute a native failure. Both preparation directories and exact drivers are retained alongside the later actual-record readback.

## Complete retention and scope

`raw-evidence.tar.xz` is **5,782,016 bytes**, SHA-256 **`7bc4ee7df9efca372d533727e18f6834ac74f8584b30f94e5072cca7fbe81455`**, containing **1,237 regular members / 35,297,525 logical bytes**. The manifest binds every member's bytes, hash and mode, followed by complete archive/live-file readback. It retains original-tool builds, complete native/protected/replay observations, both original-C pairs, source/tool snapshots, all preflights and preparation outcomes, independent actual-record readback and recovery checkpoints. Final independent archive receipts and root publication review remain outside the archive so they can bind its completed bytes.

The original compiler capsule SHA-256 is `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. All 455 restored members and their restoration receipt are retained. Absolute source/compiler/runtime paths remain part of verification. This complete evidence capsule is not a tested fresh-location self-contained restoration package. No guest/default adoption, instruction-level access-order equivalence, concurrent mutation semantics, compile-time constant specialization or universal physical-size coverage is claimed.
