# Dynamic Linux bitmap AND / OR / XOR / ANDNOT: native qualification

Date: 2026-12-30. Host generation: `recovered-local-2026-12-30-generation-2`.

The correct HIA module and eight actual wrong modules passed the original compiler, prelink gate and complete export stack checks. The native campaign and its separately audited saved replay passed. All 114 bound input files, totaling 1,363,021 bytes, remained unchanged from the first build through retention. This is component qualification; default runtime adoption and full Linux acceptance remain **HOLD**.

## Executed results

| Observation | Actual result |
|---|---:|
| HIA attempts / returns | 13,046 / 13,046 |
| Correct HIA calls | 13,038 |
| Deliberately incorrect HIA calls | 8 |
| Original-C attempts / returns | 5,516 / 5,516 |
| FFI attempt and return events | 37,124 |
| Ordinary-process HIA / C calls | 6,314 / 5,408 |
| Protected-worker HIA / C calls | 6,732 / 108 |
| Raw-null HIA metadata calls | 6,268 |
| Raw-null original-C calls | 0 |
| Retained calls / transitions / caller byte assignments | 14 / 13 / 5 |
| Actual 1 MiB HIA / C calls | 8 / 8 |
| Correct plus wrong compiled modules | 9 |
| Actual original compiler attempts / completed processes | 27 / 27 |
| Original compiled prelink gate calls | 9 |
| Complete export stack proofs | 36 |
| Saved observation corruptions rejected | 52 |
| Audited saved decoder subprocesses | 27 |
| New replay target/compiler/library/guest executions | 0 |

The legal original-C results include **2,757 real bool8 returns**, comprising 2,136 true and 621 false, and **2,759 real void returns**. `ctypes.c_bool` preserves Python booleans for AND/ANDNOT; OR/XOR preserve `None`. HIA uses unsigned integer returns. The verifier rejects integer substitutions for C booleans and rejects fabricated scalar returns for void. Canonical JSON comparison makes `True` and `1` distinct in saved corruption controls.

The catalog contributes 6,292 ordinary isolated, 464 allocated protected, 6,268 raw, 14 retained and eight wrong-module observations. Each of the four 65,536 byte-pair domains in the independent model tests is explicitly model-only; it is not added to the native counts above.

## Full count domain and actual owners

Every export uses the original six-word public ABI: pair pointer/length, full raw count, full right offset, destination pointer/length. Count normalization is unsigned 32-bit. The required size is `8 * ceil(nbits / 64)` with promoted 64-bit arithmetic; the maximum is 536,870,912 bytes. There is no former capture/count policy cap. Empty captures at the final 63 unsigned-32 counts refuse; they do not inherit the separate bulk macro's 32-bit size-wrap behavior.

Normalized zero returns before extent/right-offset checks and before any borrow or memory access. Raw controls use null pointers only for this no-access case or metadata refusal. Declared large extents are not represented as equally large resident arrays. Eight positive cases really operate on 1 MiB destination ranges and real captured readonly ranges, two per operation, with complete tails retained.

Each side has two complete physical owners, destination and readonly pair. Left and right retain their actual shared owner and exact pointer delta. There are 436 HIA and 360 C exact/partial readonly alias observations. Destination, pair, and both opposite-side owners are physically disjoint, including guard spans. Complete bytes, alignment padding, canaries, pointer metadata and loaded file/text identities are compared around every call.

Original C projects whole owners to align destination/left to eight bytes. Right must remain inside the captured pair and have an offset divisible by eight. Nonprojectable cases skip C before constructing its right pointer, recording `argv=None`, `value=None`, and no C FFI events. HIA's zero-offset exemption remains broader. Actual aligned C projections total 5,384.

For the 108 protected C calls, required end positions meet a real guard for destination 108 times, left 56 times and right 108 times; all three meet guards together 56 times. These are observed per-view physical boundaries. The readonly pair mapping and writable destination mapping are retained in every complete memory description.

AND/ANDNOT clear all unused bits in the final destination word and return a logical nonzero boolean. OR/XOR preserve original full-word padding and return HIA status zero alongside original C void. Retained verification preserves 13 exact previous-after → caller-update → next-before transitions across 14 calls, maintaining each side's own destination state and all readonly/tail bytes.

## Original tools and reference

The four correct export stack requirements are AND 13,024, OR 12,640, XOR 12,832 and ANDNOT 13,216 bytes. Across all nine modules and 36 export proofs, the maximum is **14,032 bytes**, within the unchanged 65,536-byte policy. No compiler, runtime, gate or stack policy was relaxed. Compiler-attempt audit events separately record each exact attempted executable/argv and variant, rather than inferring attempts from completed modules.

The dedicated Linux reference pins commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, 24 complete original files, 17 unchanged selected regions totaling 3,006 bytes, and eight exact original functions totaling 2,394 bytes. Its reference-only closure contains 75 inputs. The final campaign performs two fresh C compilations, separately from the preliminary pair; both complete library bytes, dependencies, tool identities and original text are retained. Exactly four exports, no undefined imports and no `DT_NEEDED` are checked.

The preliminary reference pair and campaign pair each succeed, for four actual C compile invocations in total and seven GCC driver processes per pair. Two earlier source-preparation guards failed before candidate creation or compiler invocation. Their exact failed/corrected scripts and honestly labeled historical terminal summaries remain in this archive. They are not C compile failures and are not silently erased.

The eight actual wrong modules target old capture/count caps, 32-bit size wrap, missing final-word masking, incorrect OR/XOR/ANDNOT operation, and dropped boolean output. Each passes the same original-tool structural gates and executes a safe distinguishing witness. The original-C side always uses the correct original source and correct expectation.

## Saved replay and complete retention

The saved verifier rejects 44 ordinary and eight raw corruptions, covering scalar/type changes, full backing bytes and unused pair regions, pointers/alias deltas, count/offset carriers, metadata refusals, C skip markers, loaded text, retained continuity and typed FFI events. These controls operate on saved records and add no target calls.

The independent replay audit permits only the trusted full-text decoder command, exactly three verifications for each of nine libraries. It records 27 decoder attempts, zero rejections, completed scope and inactive final state. Target load and invocation boundaries have first-line execution guards. Every part binds the same build/reference and exact campaign-local paths. The protected child's command, complete streams, timeout, exit and stopped process group are retained.

The source/model/transport preflight passed 38 Python syntax checks, six actual shell-syntax processes, 1,390 real allocation/guard transport probes and 18 explicitly synthetic typed-event checks (eight accepted, ten rejected), with zero target/compiler/library execution. Independent source tests passed 14 model tests, including two hash-seed children, and 10 reference provenance tests. Preliminary data are not substituted for the executed campaign.

The independent full-record reader first executes successfully in its `independent-observations-r2` directory. The retained earlier `r1` outer driver failed while opening a missing command file, before starting the reader process or reading any observations. Adding the external command file fixes the launch; the independent reader's bytes and every qualification input remain unchanged. Both the three-file failed launch record and complete six-file successful readback are retained. No additional subject/compiler/decoder/library execution occurs in this independent readback.

Push and pull-request filters each contain exactly 114 source dependencies plus the original compiler-capsule glob. The workflow is named **Native HIA Linux bitmap binary dynamic AND OR XOR ANDNOT**. Unrelated Makefiles, README/coverage changes and other components are outside its closure.

`raw-evidence.tar.xz` is **6,258,560 bytes**, SHA-256 **`7e3589ea311600e74d7d5ad3788684de1c227d93e992c48074eb3d904361b3fd`**, containing **1,103 regular members / 38,823,537 logical bytes**. `manifest.json` binds every member's full bytes and mode; retention reads each member back and compares it to its original file. It includes all raw build/native/protected/replay data, source/tool snapshots, preliminary reference/model/transport evidence, source-preparation history, independent full-record observation readback, original compiler capsule/restoration receipt, and checkpoint archives. The final independent archive reader/receipt and root review remain outside the archive so they can bind the completed archive itself.

The retained original tool capsule has SHA-256 `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`; its 455 restored members and restoration receipt are included. Complete evidence retention is not a fresh-location self-contained restoration claim: verifiers retain explicit absolute source/compiler/runtime paths. No fresh-location restoration, guest/default adoption, concurrent atomic equivalence, compile-time constant specialization, destination/source overlap, universal resident size coverage, or instruction-level access-order equivalence is claimed.
