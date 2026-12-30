# Linux reciprocal_scale: preserved scalar implementation

Date: 2026-12-30. Qualified host generation: `recovered-local-2026-12-30-generation-3`.

The existing 527-byte HIA implementation passed its first complete original-tool build, actual HIA/original-C comparison and separately audited saved replay. Its bytes, export identity, Python oracle and complete 8,097-row labeled corpus remain unchanged. The v2 files add qualification, a pinned original-C reference and eight compiled wrong-subject controls. All 113 final bound inputs, totaling 1,353,001 bytes, remained unchanged from the first HIA build through retention. This is component qualification; default adoption is false and full Linux acceptance remains **HOLD**.

## Actual execution

| Observation | Actual result |
|---|---:|
| HIA attempts / returns | 8,105 / 8,105 |
| Correct / deliberately incorrect HIA calls | 8,097 / 8 |
| Original-C attempts / returns | 8,105 / 8,105 |
| FFI attempt and return events | 32,420 |
| Original rows / unique labels | 8,097 / 8,097 |
| Unique raw pairs / repeated rows | 7,853 / 244 |
| Unique normalized pairs / repeated rows | 6,893 / 1,204 |
| Correct plus wrong compiled modules | 9 |
| Original compiler attempts / completed processes | 27 / 27 |
| Original compiled prelink gates / export stack proofs | 9 / 9 |
| Saved observation corruptions rejected | 40 |
| Audited saved decoder subprocesses | 18 |
| New replay target/compiler/library/guest executions | 0 |

All phases passed on their first invocation: build 18.553 seconds, native campaign 61.586 seconds and audited replay 19.781 seconds. Exact process identities, commands, streams, exits, elapsed times and report hashes are retained. No second target campaign was run for independent review or packaging.

## Scalar contract and real argument types

For raw unsigned 64-bit inputs, the result is `floor((low32(left) * low32(right)) / 2^32)`. HIA receives two actual `uint64` words and returns a full `uint64` word. Original C receives two actual `uint32` parameters and returns `uint32`. Both C arguments and its result use `ctypes.c_uint32`. Saved values must be Python integers: boolean, signed, `None`, extra-argument and narrowed-carrier substitutions are rejected.

The normalized product fits unsigned 64 bits. Correct results range from zero to 4,294,967,294. Zero inputs and a zero endpoint are admitted. The campaign includes 2,817 high-word carriers for each operand, 227 normalized-zero left operands, 304 normalized-zero right operands and 512 zero-endpoint calls. Every call retains full raw words, actual C words, results and complete loaded-code identities.

This scalar interface has no buffer arguments, memory outputs, aliases or retained mutable ownership state. One isolated worker records its PID, parent PID, exact command, successful exit, empty stderr, timeout policy and stopped process group. No protected-memory or mutable-history campaign is implied by process isolation.

## Original corpus and actual wrong modules

All 8,097 original cases retain their labels, order and repeated stimuli: 256 boundary, 4,096 grid, 480 power-neighbor, 193 threshold, 2,048 raw and 1,024 high-word rows. Complete original-row SHA-256 is `544eb2751e0c1b431f3c50cfe2f2ab35be14a2827df7c32ea727e837e198e393`; its lossless field projection is `4e009d58fe42e8bc039f9bb8b8acfd896b385ceaaa035592a9517a44d7c0b2bf`. This finite campaign is not exhaustive over all operand pairs.

Preserved HIA SHA-256 is `05e254a49637f1eb7ac9e7182d61966a12040f3743bb66014935face63c9c14c`. Original author, case source, native corpus and oracle identities are also frozen and checked.

| Compiled wrong subject | Actual HIA result |
|---|---:|
| Left operand not normalized | 4,294,967,295 |
| Right operand not normalized | 4,294,967,295 |
| Shift by 31 | 8,589,934,588 |
| Shift by 33 | 2,147,483,647 |
| Return low product word | 1 |
| Add instead of multiply | 1 |
| Wrap product to 32 bits | 0 |
| Drop result high bit | 2,147,483,646 |

Each wrong module is actually compiled and executed once. Original C stays correct for every witness. The shift-31 value remains full `uint64`, above the C domain. Exactly one HIA result exceeds `uint32`. HIA/C high-bit result counts are 1,009 / 1,012 and zero-result counts are 1,162 / 1,163; these include the deliberate wrong subjects.

## Original code, build and saved verification

The original C lock pins Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, nine complete files and five unchanged regions totaling 214 bytes. They retain the complete 100-byte original function and original unsigned typedef route. The reference closure has 59 inputs. The wrapper calls that unchanged function; Python supplies an independent expectation, not a replacement C implementation.

The restored historical preliminary pair and this campaign's own fresh pair each comprise two identical C compilations and seven GCC driver processes including metadata queries. All four libraries match the 13,416-byte file SHA-256 `8d6ba5a6b967cf3c316ed03b21bf823a100f2ff90e842a5f89da6fd6df3e03e5`. Each has one declared export, no undefined imports or `DT_NEEDED`, and exactly the recorded dependency outputs. The preliminary pair is retained separately from campaign proof.

Every HIA module is compiled twice by the original subject compiler and admitted by the original compiled gate. A separate audit journal records all 27 compiler attempts independently of completed-module counts. The preserved correct export requires 6,640 stack bytes; the maximum across all nine complete export proofs is **6,736 bytes**, below the unchanged 65,536-byte policy.

Nine HIA libraries and one C library remain sealed and open for the single worker. Every call checks the complete source file, sealed file and loaded text before and after entry. Attempt events precede FFI entry; return events retain the actual typed result. The saved verifier binds complete artifacts, source/tool/runtime identities, worker-local paths, shared build/reference identities and process evidence.

Forty real saved-record corruptions are rejected: labels, duplicate-stimulus labels, row index and type, variant, missing calls, operand values/normalization/order/arity, result values/types/ranges, the full-width wrong result, whole file/text identities, substituted libraries and ten event controls. Mutated arguments are only inspected as saved data and are never executed.

Separate audited replay permits only the fixed trusted static decoder over immutable HIA text. Nine modules verified at campaign and worker levels give 18 decoder subprocesses. The audit completes inactive with zero rejected attempts and zero new target/compiler/library/guest executions. First-line guards deny target entry or library loading during replay.

## Preparation and recovery history

The generation-2 C provenance suite passed ten tests and the independent model suite passed twelve tests, including two actual hash-seed child processes. Their original reference build, source snapshots, commands, stdout/stderr, reports and file-only verification audit were recovered from a persistent 139-member checkpoint. Every byte and mode was checked against the checkpoint. Those reports retain their original paths and identity; completed preliminary tests were not rerun or relabeled as generation-3 execution.

A host reset occurred before any reciprocal HIA compilation or target call. The old unfinished harness draft had no captured final digest. Its three candidate files were reconstructed from visible edits; no unavailable old-draft digest equivalence is claimed. The first complete final harness identity belongs to generation 3. The original 527-byte HIA, old corpus and oracle retain their established exact identities independently of that draft reconstruction. Recovery receipts, reconstruction fragments, source checkpoints and completed-phase recovery manifests are retained. The final recovery checkpoint contains all completed build/native/replay evidence and is also included.

Generation-3 harness preflight first passed 44 Python syntax checks, six actual shell syntax processes, 8,105 scalar conversion/model probes, forty explicitly synthetic saved-record controls and fifteen synthetic event checks (five accepted, ten rejected). A Python stand-in checked the compiler-attempt observer without running a compiler. These checks made zero HIA/C target calls or loads. Their synthetic records are labeled and do not count as native observations or forty additional actual target controls.

The independent reader's two preparation stages also execute no target code: the first checks its partial model/file foundation; the second checks its complete saved-reader preparation and recovered historical evidence. The final actual-record reader then passes on its first invocation, recomputing all 8,105 HIA and 8,105 C observations, 32,420 events, exact corpus identities, all wrong results and 18 saved decoder identities. It starts no subprocess, compiler, decoder, library or target call. Its complete original command, reader, driver, stdout/stderr and report are retained.

Both CI events contain exactly the final 113 dependency paths and the single original compiler-capsule glob: 114 entries per event. There are no broad source/test/tool globs or unrelated Make/README dependencies. All frozen source bytes are identical at preflight, build, native execution, replay and retention.

## Complete retention and limits

`raw-evidence.tar.xz` is **9,246,752 bytes**, SHA-256 **`3980b5e2cdb16efc69ec71cb110fd40dcd9be069c68d7eed960bf32e3a480f07`**, containing **1,427 regular members / 46,007,811 logical bytes**. The manifest binds every member's exact bytes, digest and mode. Retention rereads every archive member and live original. The capsule includes all graphs, source/tool snapshots, actual scalar journals, process captures, fresh and historical C pairs, every completed preflight, independent observations and recovery provenance. Final independent archive receipts and root publication review stay outside the archive to bind its completed bytes.

The original compiler capsule SHA-256 is `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. Its 455 restored members and restoration receipt are retained. Absolute source/compiler/runtime paths still matter to verification. This is complete retained evidence, not a tested fresh-location self-contained restoration package. No guest/default adoption, compile-time specialization, ILP32 execution or exhaustive operand-domain result is claimed.
