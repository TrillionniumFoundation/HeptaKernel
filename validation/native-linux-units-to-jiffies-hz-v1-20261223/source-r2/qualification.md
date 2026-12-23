# LP64 units-to-jiffies source qualification

**The original R2 source/model/typed-interpreter cohort passed all 26 controls.** Its immutable production document remains `docs/native-linux-units-to-jiffies-hz-v1.md`.

## Immutable candidate

The supplied-value helpers preserve Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` runtime branches for x86-64 LP64. Units and HZ normalize to low u32; the supported HZ interval is 12 through 12,287. Success publishes exactly eight bytes. Shape/profile refusals preserve the complete output root.

Milliseconds retain their bit-31 guard, conditional strict reverse threshold, LP64 special division/multiplication, and exact BC fixed-point constants. Microseconds retain the unconditional strict reverse threshold without acquiring the milliseconds signed guard. Exact MUL/ADJ/SHIFT results are not replaced with ideal ceiling arithmetic. The safe adjustment identity preserves the arbitrary-precision BC result without overflowing the u64 implementation.

Complete review packet: `91aef7ad7287e8cffdb9e248b17f029db46d8305`.
HIA: `ed65cf7942ee945ac3c5e43ce2b0372134ee0bca`.
Author: `9efd8f0b5c9b5d5f818cac32d9f5484368b5ac8e`.
Typed interpreter: `cd1a11680249b0469e706fd7640e12716939ff6b`.
R2 controls: `fdacc9d744db3ef745b52f00d9fc59f5c9d9b127`.

## Actual R2 results

| Stage | Original job | Exit | stdout / stderr bytes |
|---|---|---:|---:|
| Installation | `1a2a4bdd374-d253-15e43` | 0 | 322 / 0 |
| Preparation | `1a2a4be82e4-d253-15e5b` | 0 | 374 / 0 |
| Source26 | `1a2a4bf3a44-d253-15e6c` | 0 | 337 / 0 |

The complete inner streams are 42/4,799 bytes and report 26 tests, zero failures/errors, and 564.724 seconds. All 39 physical sources retain identical bytes/modes; 39 paths were actually read, 38 were functional inputs, and five project modules were loaded. Preparation also preserved all 39 files of the failed R1 tree.

All eight original observation files matched independent whole-file SHA256, size, mode and single-link metadata checks. Their combined size is 182,187,278 bytes. They remain intact on the source host; the complete raw capsule is a separate pending archival deliverable.

| Original observation stream | Rows | Bytes |
|---|---:|---:|
| COEFFICIENT_OBSERVATIONS | 24,576 | 7,317,123 |
| CORPUS_OBSERVATIONS | 52,473 | 163,724,889 |
| DIVIDER_OBSERVATIONS | 81 | 246,500 |
| GCD_OBSERVATIONS | 90 | 177,617 |
| GOLDEN_OBSERVATIONS | 928 | 2,440,208 |
| MUTANT_OBSERVATIONS | 24 | 525,752 |
| PARSER_OBSERVATIONS | 24 | 406,316 |
| PROPERTY_OBSERVATIONS | 25,241 | 7,348,873 |

The 928 literal observations are 116 fixed outputs at eight offsets. Coefficient rows comprise 24 fixed literals plus 24,552 profile/unit pairs. Typed-interpreter counters remain exact: 54,341 calls, 54,335 returns, 351,067 internal calls, 261,720,599 instructions, 55,536,393 blocks, 431,080 stores and 49 parses. The original six-call return difference is retained with the reviewed short-fuel and bounded-mutant refusals; no counter is backfilled.

Original source report: `aa09d00ebe0e290c40a3ea0cea24fe976a687448` (42,673 B; SHA256 `9736613c8a912255270bb3455aeb1284855fb253538fb89b697c12f2424e8ad1`). Complete process records: `e765f456135dc1e201889f2d9ac244f574fbeb3f`. Actual inputs: `027f1677cce5d51a6d59099088789bec05d4bff7`. Preparation report: `60251995c3034222d0b17f0e6851f72746192ccd`.

Source census: five functions, 38 blocks, 196 IR instructions. The object ABI prediction is `32 + 320 * 2 = 672` bytes. These source facts do not supply compiled-object or machine-stack results.

## Original R1 failure

Installation `1a2a4b303d6-d253-15d1a` exited 0 with 322/0 stdout/stderr bytes. Preparation `1a2a4b3508f-d253-15d24` exited 1 with 0/670 bytes after being started before exact-request review. Its empty-replacement inverse check failed; no preparation report or source-control result was produced.

Original request/stdin/start/terminal/full streams and report-absence response: `0f094eb5ccbe43031c6c6687707d01a90c87e9a7`. The fixture pathname and position-bound inverse corrections are recorded in `053570fc4f8ce375a0c5876fd78094b4d8336c91`. HIA, author, typed VM, independent reference, corpus and literals remain unchanged.

## Qualification boundary

The original report records no forbidden operation and zero compiler/decoder/gate/subject-load/subject-call/guest events. Original raw-u64 and timestamp JSON bytes are retained verbatim. This cohort can establish only its reported Python source/model/typed-interpreter results. It supplies no compilation, decoder, gate, native loading/calls, machine-stack, guest, privileged, shared-adapter or default runtime/syscall completion.
