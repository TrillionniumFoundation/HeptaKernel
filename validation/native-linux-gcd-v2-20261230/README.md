# Native Linux GCD v2 — original-C qualification

**The original-tool r2 build, real native campaign, audited saved replay and independent observation readback passed.** The campaign preserves the existing 6,487-byte HIA file and all 14,880 original labelled rows, including argument order and 166 repeated raw pairs. It compares the two existing exports with the unchanged original Linux `gcd` fallback in an explicit LP64 profile.

The successful campaign ran in `recovered-local-2026-12-30-generation-5`. All 122 final qualification inputs, totalling 1,514,435 bytes, remained unchanged through its build, native execution and replay. This qualifies the component and its stated interfaces. The default runtime was not changed; full Linux acceptance remains `HOLD`.

## Actual successful r2 results

| Check | Retained result |
| --- | --- |
| Original HIA compiler processes | 102 attempts, 102 successful completions |
| Compiled subject modules / original native gates | 34 / 34 |
| Export stack proofs | 68, covering both exports in every module |
| Largest required stack | 10,000 bytes against the 65,536-byte policy |
| Actual HIA calls | 14,913 attempts and returns |
| Actual original-C calls | 14,913 attempts and returns |
| FFI attempt/return events | 59,652 |
| Correct / deliberately incorrect subject calls | 14,880 / 33 |
| Sealed library loads | 34 HIA libraries and one original-C library |
| Actual saved-observation corruption controls | 113: 70 record controls and 43 event controls |
| Saved replay | All 14,913 HIA and 14,913 C observations accepted |
| Static decoder processes during saved replay | Exactly 68, with zero rejected attempts |
| New target calls, compilers, library loads or guests during saved replay | Zero |

The successful outer build, native and replay processes exited with empty standard error. Their durations were 27.346610, 52.689795 and 13.399738 seconds. One scalar worker executed the complete native plan under a 900-second limit. Its actual process identity, command, exit, complete observations, events and library identities are retained.

The harness verifies each real function signature, the library file and complete loaded text before and after every call. Saved verification binds exact arguments and integer types, observations and events, source identities, build and reference reports, worker process and campaign paths. Argument-order checks remain explicit even though the mathematical GCD result is commutative.

## Two HIA inputs and the real LP64 C interface

Both HIA exports take two full unsigned 64-bit scalar carriers and return an unsigned 64-bit result. Both original-C wrappers actually take two `unsigned long` values and return `unsigned long`; all three C values are physically 64 bits in the qualified LP64 profile.

| Export | C input values selected by the caller | Actual calls per side | Original correct rows | Correct HIA stack |
| --- | --- | ---: | ---: | ---: |
| `native_linux_gcd32_v1` | The low 32 bits of each HIA carrier, passed through the real 64-bit C ABI | 7,232 | 7,216 | 9,904 bytes |
| `native_linux_gcd64_v1` | Both complete 64-bit values | 7,681 | 7,664 | 9,904 bytes |

The numeric 32-bit profile is not an ILP32 execution. The C wrapper does not add a mask: selection occurs at the recorded caller boundary. The HIA return remains full width, including deliberately wrong returns. In particular, the added incorrect 64-bit module returns **4,294,967,296** for its zero-input witness while original C returns zero. A separately preserved 32-bit wrong-profile witness also produces an HIA value above 32 bits. Neither is narrowed away or replaced by a boolean.

The original corpus retains 83 repeated raw pairs for each export. Its correct calls cover 7,133 distinct selected 32-bit pairs and 7,581 distinct selected 64-bit pairs; neither complete physical argument domain is exhaustively tested. The original-row digest is `3fe140448ac4c4a5e999aee6a5abfd33dee56a563f951439cf15d8b2aa4ec2d5`; the v2 adapted-row digest is `8f3988965ff2c5b2e083ef6794a1bef516a1aaa8784641dc30a436229acbf8d9`.

The preserved HIA SHA-256 is `0cc3571a4d6618efb7d39ee5e3bbaa39db27717b18a4a69040c22fab0974a442`. Original author, corpus, oracle and historical mutation data are separately pinned. These scalar APIs have no memory roots, aliases, protected-memory buffers or retained mutable state; no such qualification is claimed.

## Preserved first compiler rejection and exact adaptation

The original `build-r1` completed 33 compiler processes and eleven module/gate builds. Its next `gcd32-bypassed-ordered-descent` subject compilation exited with code 2 and empty stdout/stderr. The actual journal contains 34 compiler starts, including that refusal. It made no HIA or original-C target call. The complete failed build, original source snapshots, compiler outputs and outer process record remain in this archive.

The historical ordered-descent mutation sends both branches of its `order` block directly to `done`. Its `subtract`, `correct` and `finish` blocks consequently have no path from the function entry. The v2 native catalog adapts only the two 32/64-bit instances by deleting precisely those three unreachable blocks: 768 bytes per module, from 6,459 to 5,691 bytes. It preserves the mutated branch bytes, every reachable instruction, the other export, the witness `(3, 9)` and its wrong result 9; original C returns 3. All other 31 incorrect sources are byte-for-byte unchanged.

`native_mutation_adaptations` records the original and adapted source identities and removed blocks. The successful build and complete saved verifier bind this metadata to each actually compiled subject. Independent CFG/model checks verified the exact deletion and unchanged reachable text before r2. Correct HIA, original v1 mutation definitions and old tests were never changed.

Across the failed r1 and successful r2, the retained history therefore contains **136 actual HIA compiler attempts, 135 successful completions, one compiler refusal and 45 completed native-gate calls**. These are process totals across attempts, not a claim of 45 distinct final modules. The successful native qualification uses the 34 r2 modules.

## Exact original-C provenance

The dedicated lock identifies `torvalds/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It retains 18 complete original files and two unchanged selected regions: the 86-byte `swap` macro and the 511-byte original `gcd` definition. The 68-input reference closure binds these original bytes, the exact wrappers and checked GNU/LP64 type bridge.

The selected original branch uses `CONFIG_CPU_NO_EFFICIENT_FFS=1`. This campaign does not execute the efficient-FFS branch, binary-GCD/static-key dispatch, or an ILP32 ABI. The final campaign compiles the original C twice under a controlled environment. Both 13,456-byte shared objects are identical, have exactly two expected exports, and have no undefined symbol or `DT_NEEDED` dependency. Their SHA-256 is `e9f8233268319f3afee5ca3ca851fb9ba8f3f9ad9dd1b6d7c06170379ea36abd`.

The independent preliminary reference build remains separate. It also compiled the same C twice. The retained total is four successful C compilations and fourteen GCC driver processes; there was no C compilation failure. Preliminary C builds, twelve provenance tests and pure model checks are not counted as actual HIA/original-C qualification.

## Preparation and recovery history

The original full transport preflight covered all 14,913 scalar plan rows, 113 synthetic saved controls, 19 accepted and 18 rejected extra synthetic event cases, six shell syntax checks and a Python compiler-observer stand-in. It ran no HIA/C target. The initial independent model suite passed fourteen tests; the adapted-r2 suite passed sixteen tests, including the two actual hash-seed child processes and independent CFG/source checks.

Generation 4 was reset after its source-adaptation delta preflight completed but before that small preflight directory was checkpointed. The complete tool terminal is retained, including its exit 0, 4.208226-second duration, source counts and known report identity: 39,868 bytes, SHA-256 `76e763d1c9d3cf0a176e304d6e5891e9b58a964ae33eaf4218c4fcd6589432a7`. The original delta report, local snapshots/diffs and launcher files were lost. They are explicitly identified as missing; the terminal transcription is not labelled as those original files.

The original r1 full transport preflight, all C/model preflights, complete failed build and first independent source review were recovered byte-for-byte from persistent checkpoints. The three owned r2 candidate files were restored by their exact recorded patches and matched all pre-reset digests. Generation 5 then performed a separately labelled, pure-file restoration review of all 122 inputs and a new independent incremental source review. No old C, full transport or target campaign was rerun under a historical label.

One external checkpoint-script attempt initially compared a four-field identity containing permissions with a three-field qualified source identity. The source bytes already matched. The original failure and scripts were retained; the repair compares the exact path/size/hash fields and separately checks permissions against the frozen source snapshot. It changed no qualification input and occurred before the r2 compiler started.

The independent actual-observation reader retained two file-only failures: a stale outer-process metadata key, then an assumption that the saved replay report carried the same output field as build/native reports. Its final r4 readback binds the real generation-5 source-restoration, historical-preflight and launch metadata, and derives replay location from its report parent and captured process output path. Both original failures, exact corrections and the complete successful readback are retained. These reader/checkpoint corrections did not invoke new target code or alter any actual build/native/replay record.

## One retained archive and verified publication parts

The single logical `raw-evidence.tar.xz` has **20,351,404 bytes**, **2,716 regular members** and **96,446,251 logical bytes**. Its SHA-256 is:

`46fda0b4d2d5c0c816a72edee7b903877c2b73d89dc0f56bd2a94ea50d7ef5dd`

It is published as 3 ordered byte ranges, each at most 8,388,480 bytes. Splitting preserves the existing archive bytes and members. `manifest.json` binds the complete archive and every member; `parts.json` binds the ordered ranges, original manifest and restoration script.

| File | Byte offset | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| `raw-evidence.tar.xz.part-000` | 0 | 8,388,480 | `28931803e999a6be02d7e76d7ed020992ce39f34485200ae696365526825e738` |
| `raw-evidence.tar.xz.part-001` | 8,388,480 | 8,388,480 | `14f91252c7764e6216648ad287e9015e73eb27eed13779f4aa7e94d93370dcc3` |
| `raw-evidence.tar.xz.part-002` | 16,776,960 | 3,574,444 | `72cc091c48b751b452f17588ca412e053c28cb07217b9094d8bc0b20643d4b05` |

Reassemble a fresh output using the retained command:

```sh
python3 -I -S -B restore.py --parts-dir . --output /tmp/gcd-evidence.tar.xz --receipt /tmp/gcd-assembly.json
```

Both output paths must be absent. The script checks itself, the original manifest, part names, contiguous offsets, complete sizes/modes/hashes, then checks and rereads the assembled archive. `assembly-readback.json` retains a real successful CLI execution and an additional byte-for-byte comparison against the sole original archive. This verifies archive reassembly; it does not claim a fresh-location qualification environment.

The archive preserves complete r1 failed compiler evidence and r2 build/native/replay evidence, every actual observation/event, full linked libraries and text, all compiler/gate/stack reports, both original-C build pairs and tool dependencies, frozen source snapshots, preparation/failure/recovery records and independent actual-observation readback. The preflight metadata lost in the reset is disclosed separately rather than invented. Every included member was reread and compared with its declared size, mode, hash and live original.

The original public tool capsule and manifest are retained alongside all 455 restored tool members and the restoration receipt. Capsule SHA-256 is `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. Existing verifiers bind absolute source, runtime and compiler paths. This is retained component evidence with a documented historical preflight loss; it is not presented as a self-contained, portable environment or fresh-location restoration.

The independent archive reader and final receipt are published outside the archive they inspect. `receipt.json` binds actual signatures, source identities, all per-variant results, stack proofs, 113 controls, replay audit, elapsed process records, C provenance and publication parts. The dedicated workflow triggers on the exact 122-file source closure plus the original compiler-capsule path; unrelated Makefile, README and component changes are outside that filter. Command-level details are in `docs/native-linux-gcd-v2.md`.
