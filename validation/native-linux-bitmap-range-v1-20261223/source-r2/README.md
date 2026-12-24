# Linux bitmap range SOURCE20 — actual qualification

The one frozen R2 SOURCE request completed successfully: **20 tests, 0 failures, 0 errors**, with all **43 source inputs** unchanged and **5 project modules** loaded. The independent collector verified all four identities of every input against the selection, PREP manifest, outer before/after inventories, and inner before/after inventories.

## Qualified leaf behavior

The four exports implement bitmap_set and bitmap_clear for explicit 32-bit and 64-bit unsigned-long word profiles. Both start and count retain their original raw u64 carriers before Linux unsigned-int normalization to low32. The complete captured bitmap is limited to 4096 bytes. Capture-size admission precedes the zero-count fast path; nonempty ranges use a wide endpoint and require complete word extent before the first write. Refusal leaves the entire original buffer unchanged.

The source tests cover first and last partial words, full middle bytes, high32 aliases, wide endpoints, empty ranges, capture boundaries, redzones, independent per-bit and word equations, and type/parser/pin refusals. These are bounded source-level leaves for the broader kernel effort. Native execution, the allocation subsystem, scheduling masks, default runtime integration, and whole-kernel acceptance remain unqualified by this tuple.

## Actual observations and bounds

| Original stream | Actual rows | Original bytes | Collection |
| --- | ---: | ---: | --- |
| corpus | 16300 | 40839721 | Full identity and fixed version; body pending lossless archive |
| goldens | 1024 | 1301192 | Full identity and fixed version; body pending lossless archive |
| properties | 13440 | 41975166 | Full identity and fixed version; body pending lossless archive |
| mutants | 60 | 488732 | Complete original bytes retained and published |
| parser refusals | 40 | 11168 | Complete original bytes retained and published |
| Python/observer/pin refusals | 288 | 351067 | Complete original bytes retained and published |

The original VM counters record 30896 calls and 30888 returns. The difference of 8 is accounted for by 4 admitted fuel refusals and 4 checked-shift mutant exceptions. Actual totals were 2742878 instructions, 483345 blocks, 29474 loads, and 316323 stores. The maximum-path controls verified 20528 set instructions, 20530 clear instructions, and 4102 blocks under the unchanged 65536-instruction and 8192-block limits.

The original inner log records all twenty distinct methods as OK and reports 16.920 seconds. The original outer streams contain 333 stdout bytes and 0 stderr bytes; the inner streams contain 75 and 3008 bytes. Compiler, decoder, gate, subject load/call, and guest counts are all zero.

## Evidence representation

The complete original capture contains 22 files, 1022412 bytes, and 34 version-bound pages, plus raw metadata and the original status/stream responses. Original requests, launch response, all twelve real durable files, original reports, and base64 pages are retained in the existing authorized private task directory. SOURCE omitted stdin and CPU fields; no nonexistent stdin file is claimed.

Public reports are labelled lexical projections. Only private path string tokens are changed; every original numeric token is copied unchanged. The three small JSONL streams and two inner logs are published as exact original bytes. Original physical modes remain separately recorded; Git publication mode does not replace the original mode.

The private capture was stored in two ordered original byte parts and fully read back. Its complete save/readback receipt was stored in three parts. A tool-runtime reset occurred while those follow-up copies were being read: all three files were subsequently confirmed and read in full. Their original create responses were lost and are not reconstructed. The first two private-create responses, every original producer capture, and the first complete readback remain intact in the recovered receipt. No producer or evidence write was retried.

See summary.json, independent-source-review.json, raw-stream-inventory.json, private-originals-index.json, and projection-rules.json. The original PREP public packet is 57779008109a6fcf0e408387ed04e51903987de8. Large-stream bodies totaling 84116079 bytes remain an explicit separate archive task.
