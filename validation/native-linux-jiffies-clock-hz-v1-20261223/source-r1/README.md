# Supplied-HZ jiffies, timespec64 and clock_t source qualification

The four supplied-value helpers passed the one approved 26-test source/model/interpreter run. This is a source-stage result. No HIA or C compiler, decoder, ABI gate, native library, subject call or guest was run.

The source implements `jiffies_to_timespec64`, `jiffies_to_clock_t`, `clock_t_to_jiffies` and `jiffies_64_to_clock_t` against the complete fixed Linux sources at `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The target is x86_64 LP64 with `USER_HZ=100`. HZ is supplied as a raw word, normalized to its low 32 bits and accepted only from 12 through 12287. Values retain all 64 bits.

Each public entry receives two scalar words and one mutable output view. The timespec entry writes exactly 16 bytes; the three clock entries write exactly 8 bytes. The source ABI declares four records; each public signature occupies four scalar register words. The predicted metadata size is `32 + 320 * 4 = 1312`; this declaration has not received object or gate qualification.

## Actual result

Root alone started source job `1a2a4fa38d5-d253-1638e` with the original reviewed request and key. Its authoritative terminal is exit 0, with complete outer stdout/stderr of 334/0 bytes. The inner unittest streams are 42/4879 bytes and contain 26 distinct successful method results in 275.632 seconds.

| Original observation stream | Rows |
| --- | ---: |
| Corpus | 53,892 |
| Literal goldens at eight offsets | 896 |
| All supported HZ profiles | 12,276 |
| Divider traces | 81 |
| Actual HIA semantic mutants | 32 |
| Typed parser refusals | 28 |
| Mathematical and width properties | 494 |
| Source and carrier refusals | 134 |

The literal fixture contains 112 cases and a separate 27-profile fixture. The actual typed-interpreter counters are 55,552 calls and 55,543 returns. The difference of nine is retained: short-fuel and private-contract refusals intentionally do not return normally. These counters are interpreter observations, not native calls.

The original report is [report.json](report.json), with SHA-256 `a9203981315f2d424ad0c7752378c4903c634e4aeefae4937b0e141de12b9fee`. [source-command-records.json](source-command-records.json) preserves all 13 original durable job files, the authoritative status, exact approved request, complete outer and inner streams, original report bytes and raw-file identity responses. Root holds the separate original caller start response; this collector preserves the real durable start and launch records without fabricating that response.

## Source binding

The frozen root contains 46 files. All 46 source identities and modes matched before and after the run; 45 were functional reads and five project modules were loaded. The remaining document is included in the complete source inventory. The author binds 34 dependency pins: 29 complete Linux source files, one complete GCC implementation-defined-behavior document, the retained ordinary profile lock and three full parent fixtures.

[fixed-main-input-comparison.json](fixed-main-input-comparison.json) compares these 46 inputs with the complete relevant subtrees of fixed main `f6babc32ea9e817d4aaa794de80a91e70e83fe25`: 29 new paths, 17 exact retained paths and no changes to existing paths. [inputs.json](inputs.json) is the original 12,465-byte input manifest.

The prior root-started installation and preparation jobs also completed successfully. Their complete reports and original process records are separate files in this directory. Preparation retained all 39 files of the prior forward-conversion root unchanged. Source, author and typed-interpreter inverse checks preserve their complete fixed parents; no parent suite was rerun.

## Semantic boundaries

The timespec conversion performs the original unsigned-word product wrap before division by one billion. The two forward clock conversions retain their different low-HZ operation order. The reverse conversion retains the inclusive threshold test and the wrapped, left-associated threshold calculation. The signed `clock_t` carrier is represented by its full raw two's-complement word using the pinned target/compiler documentation. Raw results are data, separate from the public status value.

Output shape is checked before HZ/profile work. Invalid inputs preserve the complete output allocation and guards. The controls include high-bit aliases, significant high value bits, wrapping boundaries, saturation sentinels, exact divider fuel, all-function SSA uniqueness and 32 actual text mutants.

## Raw archive status and remaining work

All eight original JSONL streams remain intact on the host: 67,833 rows and 64,945,002 bytes, with the largest file 61,405,709 bytes. Their full-file sizes, modes and SHA-256 values were independently read and matched to the original report. Their original integer bytes were not parsed and rewritten. The complete public raw capsule is still pending; this lightweight publication does not claim to include those bytes.

See [qualification.json](qualification.json) for exact counts and limits. Native adaptation, compiled ABI/object checks, linking, stack qualification, host execution, shared native registration and a Make/CI entry for these four exports remain separate work. Default runtime integration and full Linux acceptance remain incomplete.
