# Preserved GCD value profiles against original Linux C

This additive workflow qualifies the existing two HIA GCD exports against the complete original Linux `gcd` fallback under an explicit little-endian LP64 configuration. It preserves the existing 6,487-byte HIA source, all 14,880 original labelled corpus rows, their order and repeated stimuli, the independent Euclidean oracle, and the 32 earlier scoped returning mutants. One additional wrong subject checks preservation of the full HIA return word.

The document defines the qualification contract. Actual compilation, native execution and saved replay are established by their terminal reports and retained evidence. A source or model preflight alone does not establish native qualification. This component does not adopt a default runtime or establish full Linux acceptance.

## Value profiles and actual ABI

| Export | HIA parameters and result | Values passed to C | Actual original-C signature |
| --- | --- | --- | --- |
| `native_linux_gcd32_v1` | Two full `u64` inputs, one `u64` result | The low 32 bits of each input | `unsigned long oracle_gcd32(unsigned long, unsigned long)` |
| `native_linux_gcd64_v1` | Two full `u64` inputs, one `u64` result | Both full 64-bit inputs | `unsigned long oracle_gcd64(unsigned long, unsigned long)` |

Both C wrappers use real LP64 `unsigned long` arguments and returns. The 32-bit value profile is selected at the harness call boundary; its C wrapper does not insert a mask or change the original algorithm. It is not an ILP32 execution. The HIA bridge preserves both raw 64-bit inputs, so high carrier bits in the 32-bit profile remain visible in the observations and event journal.

All physical HIA arguments occupy scalar register words. Each public export consumes two words and is checked against the original toolchain's six-word limit before compilation. Every HIA module must retain both exports, their original parameter codes and effect declarations. The original C functions use `ctypes.c_ulong` twice and return `ctypes.c_ulong`; the HIA functions use two `ctypes.c_uint64` arguments and a `ctypes.c_uint64` result. The runtime verifies LP64 sizes before execution and verifies the configured callable types before every call.

The result is an unsigned GCD value. Zero pairs return zero, and a zero/nonzero pair returns the selected nonzero value. Neither errno interpretation nor boolean conversion is applied. Full 64-bit values, including `UINT64_MAX`, remain ordinary scalar values. A deliberately wrong result of 4,294,967,296 is retained as a full HIA value, including for the preserved wrong-width gcd32 subject where applicable.

## Original source and configuration

The reference lock binds the existing original Linux source set at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The retained selection comprises the unchanged 511-byte `gcd` function and 86-byte `swap` macro, together with 18 complete original files and the declared preprocessing/type bridge. The selected profile defines `CONFIG_CPU_NO_EFFICIENT_FFS=1`, selecting the fallback preserved in the original source.

The helper retains original source text, the exact wrapper, the explicit GNU/LP64 bridge, build environment, compiler/tool identities, dependency records and resulting ELF files. Its two fresh C compilations must produce identical libraries with precisely `oracle_gcd32` and `oracle_gcd64`, no undefined symbols and no `DT_NEEDED` dependency. A saved verification of those artifacts performs file and ELF readback without loading either wrapper.

This qualification does not execute the efficient-FFS `binary_gcd` branch, static-key state or an ILP32 ABI. It makes no claim about alternate kernel configurations. The C source is not replaced by Python or reimplemented in the wrapper. The preserved Python division/remainder oracle and independently checked model provide another comparison, while each actual subject observation also has an actual original-C call.

## Corpus and compiled incorrect controls

The original 14,880 rows consist of 7,216 gcd32 rows and 7,664 gcd64 rows. All labels are unique; 166 entry/raw-input-pair repetitions remain in their original positions. The driver binds the complete original and adapted row digests and records per-export unique and repeated raw pairs and selected C-argument pairs. Reordering, deduplicating or relabelling repeated stimuli changes the accepted corpus.

The preserved 16 scoped mutation definitions are instantiated separately for each export. They cover input normalization, zero return paths, the common-power result, comparisons, ordered descent, shifts, correction, and the other word-width profile. Their exact mutation data and literal wrong results are checked against the pinned historical test using its AST; the historical test module is not imported or rerun. Each changed source is confined to its selected function and leaves the other original function bytes unchanged.

### First real build and native reachability adaptation

The first real `build-r1` accepted the correct source and the preceding ten incorrect modules, completing 33 compiler processes and eleven original gates. The next `gcd32-bypassed-ordered-descent` subject compilation exited with code 2 and empty standard output/error. The attempt journal records all 34 starts, including that rejected attempt. No HIA or original-C subject call occurred. The complete failed build, source snapshots, original compiler outputs and outer process record are preserved.

That historical mutation sends both `order` branches directly to `done`, so its `subtract`, `correct` and `finish` blocks have no path from the function entry. The revised v2 catalog adapts only the two 32/64-bit instances of this mutation by deleting exactly those three unreachable blocks, totalling 768 bytes per module. It preserves the original mutated branch bytes, condition, witness and wrong return behaviour. It does not change the correct HIA file, old mutation data, original tests or any reachable instruction. The other function in each adapted module remains byte-for-byte unchanged; the other 31 incorrect sources are also unchanged.

`native_mutation_adaptations(source)` records the original and adapted source identities and removed blocks. The build report retains this metadata. Complete saved build verification recomputes it, compares its canonical JSON types and values, and checks each adapted text identity against the actual compiled variant. The r2 qualification compiles these explicit adapted sources; the rejected raw r1 source remains separate historical evidence. Independent CFG/model checks and a fresh source/adaptation review precede r2. The successful full transport preflight from r1 is retained with its original identity; it is not relabelled as a new execution under r2. No failed result is rewritten or treated as successful qualification.

The additional `gcd64-return-plus-u32-limit` subject adds 4,294,967,296 to the return word for its zero/zero witness. All 33 declared wrong modules must compile with the original tools and return their separately modelled wrong values for their bounded witnesses. Original C always receives the unmodified correct expectation and input conversion, including when paired with a wrong HIA subject.

The complete successful plan has:

| Item | Required count |
| --- | ---: |
| Original correct corpus calls per side | 14,880 |
| Actual compiled wrong-subject calls per side | 33 |
| Total HIA calls / original-C calls | 14,913 / 14,913 |
| gcd32 calls per side | 7,232 |
| gcd64 calls per side | 7,681 |
| FFI attempt and return records | 59,652 |
| HIA modules | 34 |
| Original HIA compiler processes | 102 |
| Original native gates | 34 |
| Export stack proofs | 68 |

These are planned acceptance counts, not evidence that a run happened. Terminal reports carry actual attempts, returns, compiler starts, completed builds and loaded libraries. Failed attempts remain separate from completed-module counts.

The physical 64-bit input-pair domains are not exhaustively tested. This scalar interface has no memory roots, output buffers, aliases, protected pages or mutable retained state. The workflow does not invent memory tests for it. Its observations instead bind the complete ordered input pair, selected C pair, actual ABI, full return word and sealed library state.

## Build and execution boundary

`tests/test_linux_gcd_v2_native.py --build` checks the final source closure, snapshots every input with its bytes and permissions, validates both public ABIs and runs the existing original native builder for the correct source and all 33 wrong sources. Each module uses two original disjoint subject compilations and one original core gate compilation. The attempt observer journals actual compiler subprocess starts separately from the counters for completed modules.

Every module must pass the unchanged native prelink, ordinary ELF and original stack-policy checks for both exports. The acceptance report records all 68 stack results rather than extrapolating from the correct source. No compiler executable or shared support module is patched for this component.

The actual campaign performs its own two fresh original-C compilations and starts one separate scalar worker with a 900-second timeout. The worker verifies the complete build and reference identities before loading. All 34 HIA libraries and the C library remain sealed and open for the worker's lifetime. Before each call, the harness checks the actual callable types and complete loaded text/file bindings, then flushes a typed attempt record. After return, it flushes the full typed result and checks the complete library bindings again.

The HIA call and correct original-C call are both retained for every row. Full observations are written to `observations.jsonl.gz`, and FFI attempts/returns to `events.jsonl`. The driver checks every stored row against the original case plan immediately. The worker report binds its PID, runtime, sources, libraries, corpus, all observations and output inventory. The parent binds the actual worker command, parent and child PIDs, process group cleanup, exit status, streams and exact campaign-local report paths.

Incorrect subjects are expected to disagree with the correct result for their declared witnesses. Their observed results must agree with the pinned incorrect outcome rather than simply being different. This catches a control that failed to execute or accidentally called the correct library.

## Saved replay and changed-observation controls

Saved replay performs complete source/build/reference/artifact verification and reads every original observed pair and FFI event in order. It binds the worker to the same campaign build and original-C report, validates actual C argument/result types, and preserves both full input words. Complete labels, repeat counts, raw-pair inventories, selected-pair inventories and observed return ranges are recomputed from the saved rows.

The replay guard denies compiler, library-load and target-entry paths. Its only permitted subprocess is the original static decoder applied to the immutable linked text. Two complete build verifications across 34 modules require exactly **68** permitted decoder processes, zero rejected attempts and an inactive, completed audit scope at return. The audit log is retained. The saved replay does not execute new HIA or C calls.

The driver also applies **113 actual changed-observation controls** to copied observations and events: 70 record controls and 43 event controls. Each control must first change the saved bytes and then be rejected by the same verifier used for original observations. Witnesses are drawn from the actual corpus, including repeated labels, both high input carriers, unequal ordered pairs, full-width C results, the wide incorrect gcd32 result and the added incorrect gcd64 result.

The controls cover both argument positions independently, argument order, argument count, missing calls, changed labels or entry points, variant identity, boolean/noninteger values, negative/oversized words, both C value conversions, HIA/C parameter types, true unsigned-long C return types, changed numeric results, wide-result narrowing, complete text/file hashes, library substitution, and extra record fields. Event controls separately cover attempt/return identities, typed argument words, return types, missing events, changed sides and extraneous fields.

Synthetic constructor/event preflight checks are labelled as such and do not count as target calls. The independent actual-record reader uses its separate model and file-only execution guard. Its output is retained separately from the qualification driver's own saved replay.

## Commands and complete evidence

Run each phase into a fresh directory. Preserve any failed directory and its report; correct a concrete source issue before beginning a distinct fresh attempt.

```sh
python3 -I -S -B tools/author_linux_gcd_v2.py
python3 -I -S -B tests/test_linux_gcd_v2_cases.py
python3 -I -S -B tests/test_linux_gcd_v2_reference.py

python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output /tmp/gcd-v2-tools

python3 -I -S -B tests/test_linux_gcd_v2_native.py --build \
  --core-compiler /tmp/gcd-v2-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /tmp/gcd-v2-tools/qualified-tools/disjoint \
  --output /tmp/gcd-v2-build

python3 -I -S -B tests/test_linux_gcd_v2_native.py \
  --run /tmp/gcd-v2-build/report.json --output /tmp/gcd-v2-native

python3 -I -S -B tests/test_linux_gcd_v2_native.py \
  --replay /tmp/gcd-v2-native/report.json --output /tmp/gcd-v2-replay
```

The workflow `.github/workflows/native-linux-gcd-v2.yml` uses explicit paths from the complete final source closure for both push and pull-request triggers, plus the single original compiler-capsule path. The workflow itself, this document, original source locks, author/catalog/reference/tests, all imported support, native gate source and stack policy are bound. Unrelated repository files do not enter the closure through a broad directory scan.

CI retains all success or failure outputs, including raw journals, compiled modules, linked libraries, native gate/stack proofs, compiler attempt logs, source snapshots, original-C commands/dependencies/tool records, worker process evidence and replay audit. Exact source, artifact and tool identities remain necessary for saved verification. Archive reassembly alone is not a claim of portable qualification at a new filesystem location; original reports still bind their source/runtime/compiler paths.

`full_linux_acceptance` remains `HOLD`, and `default_runtime_adopted` remains false for this component. This workflow adds original-C functional evidence for the existing GCD implementation without changing old HIA bytes, old suites or previously published records.
