# Native Linux software hweight v2 — original-C qualification

**Actual original-tool build, native execution, audited saved replay and an independent complete observation readback passed.** This receipt qualifies the existing four software population-count exports against pinned original Linux C in the stated LP64, non-fast-multiplier profile. It preserves the existing 5,304-byte HIA source and the complete older 79,700-row corpus, including its labels, ordering and repeated stimuli.

The campaign ran in `recovered-local-2026-12-30-generation-4`. The 119 final qualification inputs, totalling 1,373,447 bytes, remained unchanged from the first HIA compilation through native execution and replay. This is component evidence. The default runtime was not changed, and full Linux acceptance remains `HOLD`.

## Actual results

| Check | Retained result |
| --- | --- |
| Original HIA compiler processes | 78 attempts and 78 completed processes |
| HIA modules / original native gates | 26 / 26 |
| Export stack proofs | 104, covering all four exports in every module |
| Largest required export stack | 7,744 bytes against the 65,536-byte policy |
| Actual HIA calls | 79,725 attempts and 79,725 returns |
| Actual original-C calls | 79,725 attempts and 79,725 returns |
| Journalled FFI attempt/return events | 318,900 |
| Correct subject calls | 79,700 |
| Deliberately incorrect subject calls | 25, one per compiled wrong variant |
| Admitted sealed library loads | 26 HIA libraries and one original-C library |
| Actual saved-observation corruption controls | 96: 64 record controls and 32 event controls |
| Audited saved replay | All 79,725 HIA and 79,725 C observations accepted |
| Static decoder processes during saved replay | Exactly 52, with zero rejected execution attempts |
| New compiler, native-gate, target, library-load or guest execution during replay | Zero |

The outer first-attempt build, native campaign and replay processes exited successfully with empty standard error. Their recorded durations are 29.073740, 239.146522 and 77.387372 seconds respectively. The native campaign used one bounded scalar worker with a 900-second limit. Its command, process identity, exit status, complete journals, observed rows and library identities are retained.

The complete loaded text and library file are checked before and after every target call. Actual signatures are checked before calls, and saved replay binds the complete event sequence, per-row arguments, return types and values, module identity, source set, build report, original-C report and worker path. Saved replay uses the original static decoder to check immutable text; it does not invoke the subject libraries.

## Four real C signatures

All HIA exports receive one full unsigned 64-bit scalar and return an unsigned 64-bit scalar. The original C functions have distinct physical types:

| HIA export | Original-C wrapper | Actual C argument | Actual C return | Actual calls per side | Correct HIA stack |
| --- | --- | --- | --- | ---: | ---: |
| `native_linux_hweight8_v1` | `oracle_hweight8` | `unsigned int` / 32 bits | `unsigned int` / 32 bits | 3,739 | 7,120 bytes |
| `native_linux_hweight16_v1` | `oracle_hweight16` | `unsigned int` / 32 bits | `unsigned int` / 32 bits | 69,019 | 7,360 bytes |
| `native_linux_hweight32_v1` | `oracle_hweight32` | `unsigned int` / 32 bits | `unsigned int` / 32 bits | 3,483 | 7,504 bytes |
| `native_linux_hweight64_v1` | `oracle_hweight64` | original `__u64`, unsigned long long / 64 bits | `unsigned long` / 64 bits | 3,484 | 7,648 bytes |

The first three C calls receive the complete low 32 bits of the raw HIA carrier. In particular, the 8- and 16-bit routines are not pre-truncated to 8 or 16 bits by the harness. Actual records include 2,019 hweight8 and 1,722 hweight16 C calls with nonzero bits above their counted width. There are 76,241 actual `unsigned int` C returns and 3,484 actual `unsigned long` C returns. They remain integer values, with no boolean substitution.

The correct hweight64 return is at most 64. The additional deliberately wrong hweight64 module returns **4,294,967,296** for its retained zero-input witness while the unchanged original C returns zero. The harness preserves that entire HIA value; it does not narrow a wrong HIA result to the C domain. The 24 earlier, source-text-scoped wrong variants are also retained and actually compiled. The per-variant calls, witnesses and observed differences are in `receipt.json` and the complete worker records.

## Preserved corpus and actual coverage

| Export width | Original labelled rows | Repeated raw rows | Unique counted values | Repeated actual C-argument rows |
| --- | ---: | ---: | ---: | ---: |
| 8 | 3,733 | 477 | 256 | 1,598 |
| 16 | 69,013 | 749 | 65,536 | 1,870 |
| 32 | 3,477 | 221 | 2,135 | 1,342 |
| 64 | 3,477 | 221 | 3,256 | 221 |
| Total | 79,700 | 1,668 | 71,183 entry/value pairs | 5,031 |

All 256 selected 8-bit values and all 65,536 selected 16-bit values were recovered from actual observations by the independent reader. The physical 32- and 64-bit argument domains are not exhaustively tested. Repeated labelled stimuli are preserved, rather than collapsed into unique inputs. The complete original-row digest is `c50e67ab9f3361152ccbdc0184cc72998c6c3ec274d81ccb7c238c9d9a43f0a0`; the v2 adapted-row digest is `5545ee959d8b09240ae75deb328c749f0fa6995d6918df360ca666881016e75f`.

The original HIA file has SHA-256 `4734b89649c5265a8d9a0bbd17e03941f9034d17348d77b4f7574dcbcd36bb14`. The original author, cases, native corpus, per-bit oracle and earlier test source are separately pinned by the v2 author and retained source closure. No old observation or source identity was rewritten.

These APIs have no memory parameters, mutable roots or memory results. No ownership-alias, protected-memory, persistent mutation or guest claim is made for this scalar campaign. There is no ILP32 execution, no fast-multiplier branch qualification and no claim about compile-time constant specializations.

## Exact original-C provenance

The source lock binds the existing `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, 14 complete original files and six exact source regions totalling 1,702 bytes. The four original `__sw_hweight*` function bodies account for 1,552 bytes. The remaining retained regions define the original `__u64` type and selected bits-per-long configuration. The reference helper's 64-input closure binds the wrapper and checked LP64/GNU type bridge.

The helper retains the original software branch with `CONFIG_ARCH_HAS_FAST_MULTIPLIER` disabled. It compiles the selected original bodies twice in a controlled environment. The final campaign produced two identical 13,680-byte shared objects with exactly four expected exports, no undefined symbols and no `DT_NEEDED` dependency. Their SHA-256 is `5008627836affed028fa09e5dc5d5bd0558a522e5886da5ae831729ef8bca28e`.

The separate preliminary reference build also performed two actual C compilations. Both phases retain their own commands, tool identities, dependency files, library bytes and reports. There are four successful retained C compilation attempts and 14 GCC driver processes in total; no C compilation failed. Preliminary C builds and model preflights are not counted as final native qualification.

## Preserved preparation history

The first reference provenance preflight failed before starting a C compiler because its test asserted the wrong upstream repository. The ancestor source lock identifies `gregkh/linux`. The corrected check passed without changing any original C byte. Both preflight directories and the source-only correction guard history remain in the archive.

The first harness assembly receipt describes its earlier draft. Peer review found one stale completed-library count of 9; it was corrected to 26 before final source freeze, transport preflight, HIA compilation or native execution. The initial assembly receipt remains labelled as that earlier candidate, and the final 119-input snapshot has the corrected bytes.

The final pure transport preflight covered all 79,725 scalar rows, 96 synthetic record/event controls, 12 accepted and 32 rejected synthetic event checks, six actual shell syntax checks and a Python compiler-observer stand-in. These checks ran no HIA or original-C target. The independent model suite passed 14 tests, and the original-C provenance suite passed 12 tests. Their exact drivers, commands, streams, reports and snapshots are retained.

## One complete archive, ordered publication parts

The single logical `raw-evidence.tar.xz` has **17,405,992 bytes**, **1,850 regular members** and **119,160,625 logical bytes**. Its SHA-256 is:

`354593f9e41504b37fd00c895ee2127021d34e8b0648473e1ef3273db4e51a0c`

The archive is published as 3 ordered byte ranges, each at most 8,388,480 bytes. This is a split of the already verified archive, not a repacking or alteration of its members. `manifest.json` describes the original complete archive and every member; `parts.json` binds the ordered ranges, original manifest and restoration script.

| File | Byte offset | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| `raw-evidence.tar.xz.part-000` | 0 | 8,388,480 | `c6cfeb5891794717bdf1ce41bbe87059d99d3db5138056637e4f7fe2522f7df7` |
| `raw-evidence.tar.xz.part-001` | 8,388,480 | 8,388,480 | `ad3476671ab69f8c337c6aa22468e6042d6324ccb91efb0892991f322b64ce36` |
| `raw-evidence.tar.xz.part-002` | 16,776,960 | 629,032 | `d67981fdaad6327fe4fa3edb4e4ee5c965db62cf59c20900dbc76b912dec3b4b` |

Reassemble a fresh output with the retained script:

```sh
python3 -I -S -B restore.py --parts-dir . --output /tmp/hweight-evidence.tar.xz --receipt /tmp/hweight-assembly.json
```

Both output paths must be absent. The script checks the manifest identity, its own identity, part names, contiguous offsets, exact sizes, modes and hashes, then checks and rereads the complete output. The published `assembly-readback.json` retains an actual successful CLI run and an additional byte-for-byte comparison of the reconstructed archive with the original logical archive. This is verified archive reassembly; it is not a new-location restoration of the qualification environment.

The sole archive retains complete build/native/replay outputs, all raw observed rows and FFI events, compiler/gate/stack reports, original-C builds and snapshots, every frozen source input, original tools, preflight and failure history, independent actual-record observations, and source/recovery checkpoints. The packer reread every regular member and checked its contents, size, mode and live source. The independent archive reader and its receipt are published separately so they do not change the archived evidence they inspect.

The original toolchain capsule is retained with its original manifest, along with all 455 restored tool members and their restoration receipt. Its SHA-256 is `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. The verification records still bind absolute compiler, runtime and source paths. Consequently, this is complete retained evidence, not a claimed self-contained portable environment; no fresh-location qualification restoration has been performed.

## Reproduction and scope

The dedicated workflow uses the exact 119-file source closure plus the original compiler-capsule path for both push and pull-request events. It runs the full source/model checks, original-tool build, real original-C/HIA campaign and guarded saved replay. Unrelated README, Makefile or component changes are outside that trigger set. See `docs/native-linux-hweight-v2.md` for the command-level workflow.

`receipt.json` binds the actual reports, signatures, source identities, selected-domain inventory, stacks, per-variant results, 96 saved controls, replay audit, elapsed processes, original-C provenance and archive distribution. Component qualification does not promote the default runtime or close full-kernel migration blockers.
