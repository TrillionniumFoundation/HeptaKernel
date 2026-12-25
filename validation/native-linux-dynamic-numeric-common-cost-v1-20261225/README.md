# Original C comparison for the two anonymous numeric mask-value candidates

The previous same-HIA-caller experiments omitted C because its original ABI takes two numeric arguments instead of three including the native result/status selector. This checked common harness uses both actual signatures, native mode 1 only, same exact original defined nonzero mask/word rows, common input and checksum, all four arms loaded in one process. The three complete HIA graphs (original, prior PREP, combined PREP+GET) each include the original provider and all seven exports and pass the original strict gate before any call. The original O2 C source is used with no sanitizer for timing; the original complete status/refusal and fatal-UBSan qualification remain in the fixed semantic receipts. All 24 order permutations, width/op order alternates, every result checked. Each of two rounds checks 10,978,560 timed plus 228,720 preflight calls.

| Defined value path | Original HIA / combined candidate | Prior PREP-only / combined candidate | Combined candidate / original C |
|---|---:|---:|---:|
| PREP | 6.814 / 6.759 | 0.976 / 1.035 | 2.880 / 2.776 |
| GET | 7.324 / 6.462 | 6.754 / 6.490 | 2.650 / 2.962 |

The local HIA cost gain persists on the original defined value corpus and the unchanged PREP control is near parity between candidates. The original C is still approximately 2.65–2.96x faster under this actual signature-aware comparison; it does not implement the native adapter refusal/status interface. No full-kernel throughput, actual hardware/bitmap/register, or production/default adoption claim.
