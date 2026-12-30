# Integer square root v2: original-C native qualification

The existing 2,668-byte HIA implementation has now completed a fresh original-tool build, a real scalar native campaign against the pinned Linux C functions, and an execution-audited saved replay. All 15,362 original labeled cases and their order are preserved. Eight separately compiled incorrect subjects are exercised with the correct original C reference on every corresponding row.

This is LP64 component qualification. It does not establish an ILP32 execution result, default kernel integration, an exhaustive unsigned-input proof, or full Linux acceptance. Full Linux acceptance remains **HOLD**.

## Actual results

| Observation | Completed result |
| --- | ---: |
| Frozen source inputs | 123 files / 1,492,003 bytes |
| Correct original labeled cases | 15,362 |
| Separately compiled wrong subjects | 8 |
| HIA attempts and returns | 15,370 / 15,370 |
| Original-C attempts and returns | 15,370 / 15,370 |
| Calls per public entry, on each side | 7,685 |
| Recorded FFI attempt/return events | 61,480 |
| Complete HIA modules | 9 |
| Attempted/completed HIA compiler processes | 27 / 27 |
| Original native admission gates | 9 |
| Complete public-export stack proofs | 18 |
| Correct subject stack, each export | 7,696 bytes |
| Maximum across all variants and exports | 7,792 bytes |
| Stack policy limit | 65,536 bytes |
| Admitted sealed HIA/C library loads | 9 / 1 |
| Changed saved-observation controls rejected | 55 |
| Original static decoder processes during saved replay | 18 |
| New HIA/C calls, compiler processes, or library loads during saved replay | 0 |

The first final build, native campaign, and saved replay all exited successfully, in 16.859144, 68.550234, and 12.482386 seconds respectively. Their exact command lines, environments, PIDs, stdout, stderr, and report identities are retained. These timings describe the captured local generation-4 executions.

The native campaign observed 2,565 calls to the 32-bit entry with nonzero upper input bits, 2,568 calls to the 64-bit entry above the 32-bit input range, 54 selected zero inputs, 55 selected one inputs, and 871 selected perfect squares. The original C produced 1,808 returns with its high 32-bit bit set. Both sides produced 54 zero returns. Exactly one deliberately incorrect HIA return exceeded `UINT32_MAX`.

## Exact interface and value transport

| Entry | Actual HIA interface | Actual original-C interface |
| --- | --- | --- |
| `native_linux_int_sqrt32_v1` | One `uint64_t` argument, `uint64_t` return | `oracle_int_sqrt32(uint32_t)` returns LP64 `unsigned long` |
| `native_linux_int_sqrt64_v1` | One `uint64_t` argument, `uint64_t` return | `oracle_int_sqrt64(unsigned long long)` returns `uint32_t` |

The 32-bit entry selects the low 32 input bits; the 64-bit entry uses all 64 bits. The C bridge uses `ctypes.c_uint32` and `ctypes.c_ulong` for the first entry, and `ctypes.c_ulonglong` and `ctypes.c_uint32` for the second. The frozen runtime check verifies the LP64 widths. Each call checks the configured `argtypes` and `restype` before invoking the loaded function. HIA always uses a full unsigned 64-bit argument and result.

Each observation and each event records its actual entry name, full argument word, declared per-entry signature, and return type. Values must be Python integers, excluding booleans. The verifier applies the real physical type bounds separately from the expected mathematical result. This preserves the LP64 `unsigned long` return interface even though the correct 32-bit square root is at most 65,535.

The observed ranges were:

| Entry | HIA range including incorrect subjects | Original-C range |
| --- | --- | --- |
| 32-bit selected input | 0–65,535 | 0–65,535 |
| 64-bit selected input | 0–4,294,967,296 | 0–4,294,967,295 |

There are no memory arguments, writable output buffers, alias fixtures, guard-page cases, or retained mutable histories in this scalar interface. The campaign does not fabricate such observations.

## Preserved source and original labeled corpus

`src/linux_int_sqrt_v1.hepta` remains exactly 2,668 bytes with SHA-256 `1dbe4c548de3912efe000a15180dc6544de6aac41891359d63d4250764ef2549`. The old author, old case catalog, original 15,362-row corpus, binary-search oracle, and their frozen inputs remain unchanged. The new source author verifies 34 preserved legacy input identities.

Both entries retain 7,681 original rows. There are 14,542 distinct `(entry, raw input)` pairs and 820 repeated pairs, with 410 repeats per entry. After the 32-bit entry's normalization there are 14,056 distinct `(entry, selected input)` pairs and 1,306 repeats: 896 for the 32-bit entry and 410 for the 64-bit entry. Labels and order are checked independently from values, so repeated stimuli are not collapsed.

The existing corpus includes literal boundaries, the complete low 12-bit input domain for each entry, power and square neighbors, generated full-width inputs, and upper-bit aliases. The eight new wrong-subject witnesses are appended to that original sequence. The finite corpus is not an exhaustive 32-bit or 64-bit input domain.

## Original Linux C provenance

The original source is pinned to Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The dedicated source lock binds 18 complete files and 11 unchanged selected regions, totaling 1,441 selected bytes. Three original function bodies total 903 bytes. The C reference has a separate 69-file source closure.

The bridge retains the original generic `___fls` implementation, its `__fls` selection, LP64 `int_sqrt`, and the original LP64 inline `int_sqrt64` dependency. The original `__always_inline` and `__attribute_const__` definitions are retained from the pinned compiler-attributes header. The 32-bit wrapper explicitly converts its `uint32_t` input to the original function's `unsigned long`; the 64-bit wrapper uses the original LP64 header path. The alternate ILP32 implementation is preserved as source context but was not executed.

The final campaign built two byte-identical C libraries with the recorded compiler, subordinate tool identities, flags, controlled environment, and dependency lists. The library is 13,480 bytes, SHA-256 `5ab0f7d5bba1c306d228bd8e274716b0f32779f19c8cbffe6e731bf58e035902`, with exactly two required exports and no undefined symbols or `DT_NEEDED` dependencies. The frozen reference helper binds the wrappers; the dedicated source lock binds the original regions and selected profile.

## Eight actual incorrect subjects

Every row below ran an actually compiled HIA variant and the unchanged correct original C function. All other source structure and complete providers remain subject to the original compiler and native gates.

| Incorrect subject | Raw input | Observed wrong HIA return | Correct original-C return |
| --- | ---: | ---: | ---: |
| `sqrt32-not-normalized` | 4,294,967,300 | 65,535 | 2 |
| `sqrt64-truncated` | 4,294,967,296 | 0 | 65,536 |
| `sqrt32-initial-power-too-small` | 4,294,967,295 | 32,767 | 65,535 |
| `sqrt64-initial-power-too-small` | 18,446,744,073,709,551,615 | 2,147,483,647 | 4,294,967,295 |
| `sqrt32-strict-comparison` | 4 | 1 | 2 |
| `sqrt64-strict-comparison` | 4,294,967,296 | 65,535 | 65,536 |
| `sqrt32-return-plus-one` | 0 | 1 | 0 |
| `sqrt64-return-plus-one` | 18,446,744,073,709,551,615 | 4,294,967,296 | 4,294,967,295 |

The last witness is deliberately outside the C return domain. Its HIA value remains a full unsigned 64-bit observation and is never narrowed to the C width.

## Sealed execution and saved replay

One separately captured scalar worker executes the complete plan. Exact worker argv, PID and parent PID, result path, normal exit, and absence of timeout are checked. All nine HIA libraries and the C reference remain open for the worker lifetime. Before and after every call, the loader checks the complete sealed library file and loaded `.text` identities.

The saved verifier binds each row to the exact case index, label, entry, variant, raw argument, per-entry C conversion, return, loaded-code identity, and adjacent attempt/return events. The 55 changed-observation controls comprise 41 record controls and 14 event controls. They cover repeated-label substitution, raw-value normalization changes, entry and signature swaps, signed/boolean/`None` returns, incorrect upper result bits, the wide wrong result, code-binding changes, and missing or extra events. They modify saved observations; they do not invoke corrupted native code.

The standalone saved replay installs the unchanged execution guard before verification. It admits only the exact original static decoder command over the frozen `.text`, checks all eight wrong modules and the correct module twice, and records 18 attempts with zero rejected attempts. It performs no new HIA/C target calls, library loads, compiler processes, native gate calls, or guest executions. The two complete passes are the top-level build verification and the worker's build verification.

The independent reader recomputes scalar results and verifies complete records, events, signatures, original-C source and ELF binding, compiler-attempt receipts, controls, decoder receipts, and historical evidence under a deny-execution guard. Its actual-record first run passed. A separate external reader and receipt beside this archive record the final archive/live-member review.

## Preflights, recovery, and preserved failures

Historical generation-3 preflights remain at their original recorded paths and retain their original bytes. Twelve original-C provenance tests passed. Thirteen independent model/ABI/preservation tests and two real hash-seed child processes passed. These completed tests were restored from the persistent checkpoint after the host reset, not rerun.

The first historical C reference build failed during its first compile because a wrapper-side bare function-pointer assertion did not match the original attributed helper. That failed attempt and all diagnostics are retained. The correction changed only the wrapper's unevaluated return-type check; original C regions and the source lock were unchanged. Historical reference r2 then completed two identical C compilations. The final native campaign independently compiled its own fresh pair. The archive therefore retains **five actual C compilation attempts: one failed historical attempt and four successful compilations**, with 20 total GCC driver processes including recorded metadata queries: 6 failed-preflight processes, 7 successful-preflight processes, and 7 final-campaign processes.

The first historical model preflight's external audit incorrectly rejected an authorized Python `posix_spawn`. Its failed driver and output remain present. The corrected audit allowed only the two child commands matching the approved `Popen` records; the model source did not change.

The generation-3 connection ended during the unfinished closure-generator step, before any int_sqrt HIA compilation or target execution. Generation 4 recovered the exact native-driver draft from its complete recorded fragments and matching prior digest. The documentation and initial workflow draft were reconstructed without claiming an unavailable prior final digest. The first successful final workflow generation produced the current 123-file closure.

The final transport preflight passed 15,370 explicitly synthetic model/ctypes conversions, 55 synthetic saved-control witnesses, and 21 synthetic event checks (7 accepted, 14 rejected). It checked 44 Python sources and six actual shell syntax processes, plus one explicitly identified Python stand-in for the compiler-attempt observer. It made no target calls or compiler invocations. Those synthetic observations are not native qualification.

The source recovery receipt records 271 exact recovered files, including separately labeled historical entry-preparation work outside this qualification. The archive binds the receipt and the relevant original source/preflight checkpoints without treating unrelated entry work as qualification input. The original tools were separately restored with all 455 members and 21,021,422 bytes checked, without executing the compiler, decoder, native gate, or target. The final 123 source inputs remained unchanged from build through replay and retention.

## Archive and review

`raw-evidence.tar.xz` is **10,957,144 bytes**, SHA-256 **`6e32d8991b58a318c18d0a3be6d4fb31abf70b10bb79ef5362694d5459ebb1b2`**. It contains **1,642 unique regular members / 56,157,450 logical bytes**. The packer rereads every member, checks its full bytes, hash, size, and mode, and compares it with the retained original. No links or sparse members are accepted. `manifest.json` records every member and its original-path mapping; `receipt.json` binds the actual campaign, replay, source closure, tool restoration, independent observations, and pack process.

The archive includes complete builds, original gate and stack evidence, both final C compilations, all raw HIA/C observations and events, the audited replay, exact source snapshots, historical failed/successful C and model preflights, independent source/preparation/actual-observation readers, generation-4 recovery fragments and checkpoints, the restored original tools, and the pinned public original-tool capsule. The separately retained through-replay checkpoint permits recovery of the completed campaign without repeating target calls.

This is complete retained evidence, not a freshly proven portable restoration package. Reports still bind original absolute runtime and tool paths. The original public capsule is `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/raw-evidence.tar.xz`, SHA-256 `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`; the verifier expects the recorded `/tmp/heptakernel-0095-ordinary-tools` and generation-4 evidence paths. No fresh-location restoration is claimed.

The dedicated workflow has the same complete test matrix and exact dependency filters for push and pull-request events: all 123 source files plus the single original compiler-capsule glob. Root Makefile, README, and unrelated new components are outside this frozen closure. Reproduction commands and the detailed scalar contract are in `docs/native-linux-int-sqrt-v2.md`; this receipt records the completed local execution, not a future CI result.
