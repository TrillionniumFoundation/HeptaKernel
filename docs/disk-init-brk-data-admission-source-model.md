# Brk data admission: bounded source-model evidence

## What this record establishes

The exact closed HIA source `disk_init_brk_data_admission.hepta` was interpreted 739 times using the unchanged, previously reviewed Python source model. Every result matched a separately written integer and record oracle. Every byte of each allocated input and its redzones remained unchanged. No native code, provider, library, compiler, linker, VM transaction or guest was executed.

This is evidence for the new inactive admission prefix. The existing active and exported brk route remains unchanged and can bypass it. This evidence does not close the runtime RLIMIT_DATA blocker or qualify the appended VM route as a complete Linux brk implementation.

The closed source has nine functions, 50 blocks, 361 value instructions and 72 internal call sites, with no imports and no stores. The source-model parser counts 411 statements because its count includes the 50 terminators. Its single export is `native_disk_init_brk_data_admission(readbuf[192], readbuf[40960]) -> u32`.

## Fixed identities and attribution

| Item | Git blob | SHA256 |
| --- | --- | --- |
| Closed HIA source | `5475f38c9feb2a88aeb4843bc3d260ecaa99e7f7` | `4fd8463a2ab81f3ca9a76a7a6055aa321123e64eeeccae020e6530f348386cc8` |
| Unchanged source-model core | `17640f77dd5ccaeb1a67042ca2006145cf1b286d` | `df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b` |
| Driver actually used for the 739 calls | `0806789525a18f522a9d1ee62b5c33a820eb420c` | `3fa2e76ea6a541789c3c86f0ba9499fc10a4f7ed55766eead25159fe870671cb` |
| Actual model report | `51c71f2c2a36a71465b7284d4f482a05008e8612` | `1bda0ea70b3b9f8ba22a9946533c66bad34badb806aac3e326024c26f5dfc2aa` |
| Driver with receipt I/O correction | `57e2d711bb81b7c7747cf8945f37c9fe4926c58b` | `d75c390a538b4097dc546a48bfab6a2e34ca2756eff2ddc26d8161839087001e` |

The model core is loaded by compiling its exact, already verified Python bytes. The HIA source is only parsed and interpreted; it is never evaluated as Python. Imports and unknown source operations are refused. Each call has a 120,000-step limit and a depth limit of 16. The completed campaign used 7,665,644 model steps in total; the largest case used 11,628 steps and the maximum observed depth was six.

The fixed source and ABI snapshots in the evidence directory belong to the original run. The original driver and raw report are retained unchanged. The receipt I/O correction was made after that run. It does not inherit or reattribute the 739-call receipt, and it was not used to rerun the HIA source.

## Actual outcomes

| Status | Meaning in this prefix | Observed calls |
| --- | --- | ---: |
| 0 | Minimum/data relation admitted after metadata binding | 330 |
| 1 | Minimum/data relation refused | 246 |
| 128 | Root shape refused | 8 |
| 129 | Brk record format refused | 14 |
| 130 | Limit pair format refused | 5 |
| 131 | VM projection format refused | 14 |
| 132 | Locking flag encoding refused | 2 |
| 133 | ELF accounting format refused | 12 |
| 134 | Policy and context disagree | 81 |
| 135 | Context version/geometry words refused | 16 |
| 136 | Transaction phase refused | 5 |
| 137 | Full-width syscall number refused | 6 |
| **Total** | **All matched the independent oracle** | **739** |

The 558 numeric boundary cases vary current brk, file-backed data length, requested address and the data soft limit. They include finite-limit equality, one above the limit, UINT64_MAX infinity, raw addresses below the minimum, unsigned wrapping arithmetic, shrinking requests and requests in the same page. The minimum and data checks occur before any page rounding or provider call. Cases above the fixed arena do not establish later backend acceptance.

The remaining cases inspect every payload word, every byte of the 64-byte brk record, the six mapping projection fields, all 14 context profile words, full-width phase/syscall values, exact root sizes, generation boundaries, default-locking encodings and admission priority. Three cases deliberately alias the two read-only views within one ordinary allocation. This checks the declared read-only alias contract; it does not qualify a native mutable-loan contract.

The complete comparisons covered 30,328,450 root bytes and 94,400 redzone bytes. The model recorded zero buffer stores, zero written positions and no loans. Readback of the saved cases made zero additional HIA calls.

## Full case custody

The case stream includes each full allocation before the call, view offsets and shared-storage identities, result, independent oracle result, model receipt and exact after-call identity. The driver compared the complete after-call allocation to the saved before-call allocation, then reopened and validated every compressed case record before writing PASS.

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| Raw model report | 9,780 | `1bda0ea70b3b9f8ba22a9946533c66bad34badb806aac3e326024c26f5dfc2aa` |
| Decoded JSONL stream | 64,135,471 | `91c9433245d9ea57b04f00189019be4bec1c3c582d68859f702025183a9a4ba2` |
| Gzip stream | 1,184,990 | `8405a113bcc66d0a4339d616b05eaca8b6f12822a429628bcaecc7e9b973d07e` |
| Base64 text, including its final LF | 1,579,989 | `030d881efc1670067ec1ad711c9943ad2d1ac8fa9c86990c3d1af305b2e02862` |

The base64 text is Git blob `be5a841ea93173b53118771f01fa2e9965024036`. Remove its single final LF and decode the remaining base64 to recover the exact gzip bytes. The manifest also binds all five original input snapshots and the actual stdout/stderr. The outer Python process exited zero. Stdout contains progress and the final report identity; its captured stderr is empty.

## Receipt I/O correction

Independent review found an exception-path defect in the original driver: the final PASS write, chmod and self-read were outside its failure handler. An exception from chmod or read could therefore have left an unverified PASS file. The actual 739-call run completed normally and its original report was successfully self-read and subsequently read back from GitHub byte for byte. That observed result is retained with its original driver identity.

The revised driver adds `write_verified_receipt` and places the final PASS write inside the existing handler. The helper uses exclusive creation, checks the complete bytes, and removes only its own unverified file on any exception. FAILED receipts use the same protected writer. The eight other original functions, including the fixture generator, independent oracle and all case definitions, have unchanged ASTs.

The separate `check_brk_admission_receipt_io.py` selects only the exact `need` and `write_verified_receipt` AST definitions from the verified revised Python bytes. It does not import the driver or model, and does not interpret HIA. Sixteen file-only controls actually passed: both PASS and FAILED bytes were exercised under success, pre-create refusal, partial write, close, chmod, read, comparison and pre-existing-file conditions. Unverified files owned by the helper were removed. Pre-existing files were preserved.

The file-only report is Git blob `2f470ba26f68a673582b2d794f07f17bad2ec4bb`, 5,359 bytes, SHA256 `b65a2802e0abd2ef9d8d48ba3dab9e93f2da0e6baab13ae7ac5d1e1596449731`. These 16 controls are receipt tests, not additional HIA or native calls.

## Remaining runtime obligations

The fixtures deliberately do not assert a physically valid PMM, an authentic current task, an authoritative process limit, a stable MM lifetime or a real lock. Status zero admits only the early minimum/data relation. It does not establish VMA placement, mlock acceptance, capacity, physical allocation, zeroing, publication or successful Linux brk semantics.

The appended privileged VM route has only source and control-flow evidence. Its original provider and full-width return path were not interpreted, replaced with a double or executed. Active caller migration, payload acquisition and continuity, remaining Linux checks, original compiler/object qualification, whole-caller stack and actual runtime validation remain separate obligations.

The fixed original interpreter is a bounded source subset model. This campaign does not prove its native lowering, compiler behavior, memory model, privileged instructions or complete range-loan semantics.
