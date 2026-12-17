# Captured per-CPU sum: independent saved-data reviewer source

## State and purpose

This is an **unbound source-only** reader for the original captured-sum model campaign. Its proposed active path is `tools/review_linux_percpu_counter_sum_saved.py`; the reviewed staging file ends in `.py.in`. The complete candidate is Git `3b57e6ef1d3078c903a790a78ad9e3be39b70767`, 84,691 bytes, SHA256 `affb414ae8a6c6cc909c11d7e6485ea513f9080e9d308ab170f5d8a6d6fd4766`.

`ACTUAL_PINS = None` remains in the source. The gate returns `HOLD_UNBOUND_ACTUAL_EVIDENCE` before input-byte reads, output creation or pure fixture arithmetic. The original run's evidence is now preserved separately, but this draft has not bound it and has not been executed. Its eventual use requires a separate reviewed binding of exact actual API, job log, archive and every member identity. No model result is inferred from this source preparation.

The baseline is the complete unbound count-read saved-data reader `ba4488807ef189417b5698b6d647bd163760b265`. Seventeen complete literal patches reverse to every byte of that baseline. Thirty-seven top-level definitions remain; 22 complete definition spans are unchanged. Comparison uses plain source text, not Python AST parsing or a language validator. The full before-and-after patches are retained in the source relation.

## Independent numeric relation

The reader handles exactly the two original SMP captured-sum exports. A successful input contains one eight-byte global count followed by zero or more eight-byte local carriers. The output contains exactly eight bytes. Invalid size, alignment or output shape yields component status one with no payload access and unchanged output. Valid shape yields status zero.

The oracle decodes the first word directly as a signed 64-bit integer. Each later carrier contributes the signed 32-bit integer in its low four bytes. It adds those integers in Python's unbounded integer domain, encodes the final result modulo `2^64`, and applies a zero clamp only when the final signed sum is negative and the positive export is selected. No intermediate sum is clamped. The carrier's high 32 bits never contribute numerically, while the complete eight-byte carrier remains in the expected access journal.

A separate per-row flag records whether every signed intermediate prefix is representable in `[-2^63, 2^63)`. Outside that domain, the result checks only the explicit HIA modulo extension. Original C signed-overflow target equivalence remains **OPEN**. No compiler flag, C implementation or actual CPU operation is tested by this reader.

The pure finite input recipe is retained from original driver `184b9bd32ad4343f103474485833dc3b8ec57ec9` under five transparent literal substitutions: the function name, assertion helper, word packer and two integer constant names. The complete inverse is recorded. This preparation does not enumerate that recipe. The maximum 256 local words belongs solely to the original bounded fixtures; it is not a new HIA or Linux CPU-count limit. Empty local lists are numerical packets and do not establish that a live Linux CPU selection may be empty.

## Exact original-record checks

A future bound run must check every original JSONL line against its raw byte identity and complete index. It compares the full pre/post input and output allocations, including both 32-byte guards. All admitted input octets appear once in ascending order before the eight output stores. The expected access hash is derived directly from these saved byte arrays. It does not replace, subclass, hook or call the original source model.

The original five-function receipt is checked with closed arithmetic formulas. If `N` is the number of local carriers, `M` the number whose low signed32 contribution is negative, and `C` indicates a final clamp:

| Original path | Expected original steps | Maximum call depth |
| --- | ---: | ---: |
| Shape refusal | 18 | 1 |
| Sum success | `303 + 154*N + 4*M` | 3 |
| Positive-sum success | `307 + 154*N + 4*M + 3*C` | 3 |

The formulas accompany complete expected function, block, branch, operation, byte-access and written-position maps. They do not form an instruction interpreter. The reader also checks the unchanged core bookkeeping equation and fixed 2,000,000-step/depth-32 limits saved in each receipt.

Six alias cases retain the original 256-byte shared allocation and 24-byte input/eight-byte output geometry. They are refusals before entry with zero source steps and remain distinct from component returns. For `Ncases` ordinary rows the original ledger must contain exactly `2*(Ncases+6)` ordered events. The full ledger bytes, original trace summary and all row identities must agree.

## Source and archive closure

| Role | Count | Provenance |
| --- | ---: | --- |
| Original model source inputs | 26 | Original 25 frozen files plus the unmodified driver |
| Original CI source inputs | 30 | Model sources, model peer, model root review and the two original CI files |
| Original model regular files | 31 | 26 source copies, four data artifacts and the original report |
| Original CI archive members | 66 | 31 model files, 30 source copies, two streams, two invocation receipts and parent report |
| Additional static CI root review | 1 | Corrected `aa9cb48101236ad678238cda14e97d97ce424557`, outside the original archive |
| Fixed reader sources | 31 | The 30 original sources plus that separate static review |
| Reader sources including itself | 32 | No original archive count is changed |

The 31 fixed files total 755,429 bytes. Including this candidate gives 840,120 bytes across 32 source paths. The baseline and its peer are separately recorded derivation references; they are not additional members of the original run. All fixed input and ancestor bytes were read and hashed during preparation.

The corrected CI root review must be a JSON object with its exact frozen identity, positive static status and candidate/workflow bindings. It is deliberately read separately from the original 30-file CI snapshot loop. An earlier review at the historical run's path is not substituted for it. This preserves both the original archive and the corrected source-review provenance.

Actual evidence consists of six immutable raw files: run API, jobs API, artifacts API, full BOM-preserving job log, archive manifest and complete base64 gzip transport. A later descriptor must fix the successful run/head/job/attempt and every one of the 66 original member identities and `0600` modes. The reader checks official provenance, all four log exports, gzip integrity, safe regular-member names, complete source copies, original command streams and invocation receipts before pure arithmetic begins.

The original command remains one Python `-I -S -B` driver with empty PATH, C locale, fixed source path and 2,400-second timeout. The reader does not launch that command; it verifies the saved original records. It preserves the baseline bounds: 3,000 ordinary cases, 64 MiB decompressed trace, 65,536 bytes per saved line, 128 MiB per evidence file and 160 MiB archive decoder cap. No limit is increased to accommodate an outcome.

## Output and failure behavior

A successful future saved-data run writes `checked-records.jsonl` and `report.json`, with schema `heptakernel.linux-percpu-counter-sum-saved-data-review.v1` and status `SAVED_DATA_NUMERIC_REVIEW_PASS`. The report names the whole original model receipt, original 30-source set, additional static CI root, complete archive and each new checked-record identity. Original JSON, gzip, case bytes and reports are read only and are never rewritten.

The original exclusive-create and complete-byte write/read helpers remain unchanged. Failures remove an unverified new PASS before fallible secondary inventory work; cleanup errors are captured, and the protected failure path preserves the original error. The last complete read and final output print remain inside that failure closure. Only fresh output files belong to the reader.

No Python AST, fixture enumeration, reviewer invocation, HIA parser, model, compiler, linker, emitted subject, provider, library, guest, CI dispatch or ref update occurred during this source preparation. No input authenticates CONFIG_SMP, a CPU mask, live capture order, atomic loads, lock/IRQ/migration state or task/MM ownership. The current input protocol represents already captured ordinary data. Saved-data numerical qualification, original machine compilation and active runtime acceptance remain separate; full Linux acceptance remains **HOLD**.
