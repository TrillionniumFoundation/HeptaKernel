# Linux find-bit v1: actual source qualification

All 20 controls passed against the complete unchanged 41-file source tuple. The four HIA exports implement bounded next-set-bit and next-zero-bit searches for 32-bit and 64-bit unsigned-long value profiles.

## Actual results

| Measure | Observed result |
| --- | ---: |
| Source controls / failures / errors | 20 / 0 / 0 |
| Complete unchanged source inputs | 41 |
| Actually loaded project modules | 5 |
| HIA functions / blocks / source instructions | 4 / 88 / 636 |
| Interpreter parses | 75 |
| Interpreter calls / normal returns | 23,392 / 23,384 |
| Corpus / literal executions / property observations | 12,028 / 1,024 / 10,244 |
| Independent literal facts | 128, each checked at 8 output offsets |
| Distinguished semantic mutants / parser refusals | 42 / 32 |
| Carrier, observer, pin and fuel refusal records | 236 |
| New native compiler, load, call or guest executions | 0 |

The eight admitted interpreter failures comprise four deliberately short instruction budgets and four zero-candidate mutations that exhaust the unchanged block budget. All 20 test outcomes are preserved in [method-outcomes.json](method-outcomes.json), with the unchanged original [stdout](source.stdout.txt) and [stderr](source.stderr.txt).

## Implemented contract

- `native_linux_find_next_bit32_v1`
- `native_linux_find_next_zero_bit32_v1`
- `native_linux_find_next_bit64_v1`
- `native_linux_find_next_zero_bit64_v1`

The explicit interface accepts a stable captured bitmap of at most 4,096 bytes, raw size and offset words, and a disjoint eight-byte output view. A successful search writes the selected position, or the normalized size when no matching bit remains. Invalid admitted wrapper inputs return encoded EINVAL before changing the output. Nonempty searches require every accessed unsigned-long word to be fully captured; bit numbering is little-endian and least-significant-bit first. The complete frozen contract is in [native-linux-find-bit-v1.md](../../../docs/native-linux-find-bit-v1.md).

## Original evidence and exact source identity

[Root review](root-final-review.json) records 141 independent checks of the actual source result, the original process records, exact report projections and all 55 candidate Git objects. The separate preparation records retain the preceding 206 static checks and 85 actual preparation checks. Publication preserves all 41 tested source identities.

Twenty complete original files, totaling 804,070 bytes in 29 pages, are retained privately. This includes all 12 existing process files, complete inner/outer logs and the three smaller result streams: semantic mutations, parser refusals and carrier/observer/pin refusals. The original source request omitted stdin; the actual absence of stdin.bin is retained.

At the original SOURCE20 checkpoint, the corpus, golden and property streams totaling 60,522,448 bytes had complete metadata checks only; [raw-stream inventory](raw-streams.metadata.json) retains that historical state. The subsequent [completed lossless archive](../source-raw-xz-r1/README.md) preserves all six original streams: 61,206,379 bytes and 23,606 newline records in six complete XZ objects totaling 704,620 bytes. The archive producer checked full decompression against each original file; root verified every archived byte, its original fixed-version capture and the exact base64 Git create request.

The two [report](report.projection.json) [projections](suite-report.projection.json) replace 18 sensitive string tokens with opaque aliases. Every one of the 472 numeric tokens, including two wide timestamp words, is copied exactly. Root verified complete forward and reverse reconstruction against the private original bytes. [Private-retention index](private-retention-index.json) records the original identities without exposing operational requests or locations.

## Remaining work

Native object generation, ABI/stack checks, host execution and shared bitmap/cpumask integration remain open. This bounded leaf does not change any of the 659 source-family, 422 syscall or 17 whole-system gate states. The complete-kernel and inventory-complete flags remain false.
