# Production anonymous configuration: complete runtime102 evidence

The HIA anonymous configuration owner replaces the static 256-byte coordinator
header. The [versioned composition](../../docs/native-disk-init-anon-config-runtime-v1.md)
retains all 101 original objects and metadata, adds the qualified owner, and
binds the real ELF64/ELF32 initial state, pointer transport, refusal guard and
four final-image stack proofs. The [default entry](../../docs/production-kernel-entry-v1.md)
produces the same two images through a fresh five-stage build.

## Actual execution and replay

The campaign executes all 24 distinct production cases: twelve runtime,
four anonymous-memory, four mprotect and four usercopy cases. Its 696 syscall
entries have 696 returns. Sixteen post-configuration observations have the
canonical initialized header; eight early refusals retain a zero header.
These are observations of state at the retained stops, rather than direct
instruction-level tracing of every configuration write.

The complete anonymous-memory cases record 808 allocated, freed and zeroed
pages; the mprotect cases record 426. Usercopy cases record 26,090 native copied
bytes. Separate strict saved aggregation verifies all 24 cases against their
raw dumps, serial output, disks, registers, image identities and original
observers. Forty-four real-image mutations, nine strict JSON controls and
nineteen previously retained pure-data observer controls are archived with
their own attribution.

| Retained identity | SHA-256 |
| --- | --- |
| runtime102 v4 build report | `9eb1263302d1027dfe3295047d12236c8fd667d638b0892f6dd9545132d52f7c` |
| Actual 24-case report | `897109889cab79b85c94845d9dc32a1776ac092753cd86eda5e39720d720d259` |
| ELF64 | `12c1c601c3e5b2a23c72d841659a74e69bd70ce4dd60dbd539c08d8eaba5d4d3` |
| ELF32 | `f6bdb37707dc72d998ced5b4214908bee99e2f6f8b5f5713db867caf979586ae` |

The campaign uses the [original qualified QEMU 10.0.13 runtime](../../docs/hia-qualified-qemu-runtime-restoration-v1.md).
The binary and its captured loader/runtime have separate recorded identities.

## Complete build archive

`build102-evidence.part-000` through `part-002` concatenate into
`build102-evidence.tar.xz`: 2,583,524 bytes, SHA-256
`60665f420a2784926394a588c41e53a9d8058df2f863d550dff5c7b35b09e968`.
The archive contains 2,693 regular files and 134,919,329 original bytes,
including v4, earlier failed attempts, raw objects, native component evidence,
reports, proofs and controllers. All original member bytes and modes were
reread. The index and compressed member manifest are adjacent to the parts.
The six originally uploaded build/review blobs were also completely read back
from the public Git blob API.

`build102-ci-source-review.json` records a read-only review of the earlier
workflow SHA-256 `e21f5203cad1f6e8ddb3a755dd9845f6e3ed6b77552ed4e995fab95476a8f8b9`.
Its missing `docs/**` event filters are corrected in the final default-entry
workflow and checked in that entry's separately retained syntax result.

## Complete execution archive

`production24-evidence.tar.xz.part-00` through `part-04` concatenate into
`production24-evidence.tar.xz`: 16,988,376 bytes, SHA-256
`b6d7f431fbf3ebead883a31fe2017c6d2a88bf605b18d2b97e0a8bb43cb9bed6`.
The 5,333 regular members contain 520,446,181 original bytes. This includes
the complete campaign and independent aggregate, raw disks and dumps,
serial/register data, controls, source snapshots and controller receipts.
Every member, original byte payload and mode was reread.

`production24-receipt.json`, `production24-summary.json` and
`production24-manifest.json` record the complete scope and individual part
identities. The complete build and QEMU runtime are explicit external
inputs; the execution archive does not duplicate their full closures.
Original absolute paths remain unchanged throughout the evidence.

Whole-Linux acceptance remains `HOLD`. These 24 cases describe this production
configuration suite, separately from the retained 83-target fault-controls
workflow and the repository's complete Linux obligations.
