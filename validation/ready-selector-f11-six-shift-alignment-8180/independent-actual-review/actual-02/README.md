# Independent actual review of f11 six shifts and alignment

The second independent reviewer completed its unique first observation: original `8eb676`, exit 0, no session. Its whole 129,254-byte result is `7f1d8f3d4ea170ad9d80c39a61cb272aca81f008` (SHA-256 `692b51b7a240a9faada8b998f5e1e78a21d2d12668b6cc1282411a562ec02df9`). The original 651-byte stdout, empty stderr, exact frozen command and source/recipe gate are retained. The output directory contains only the complete result; no failure marker exists.

## What the saved-data review completed

The reviewer bound original author observation `d02776`, the full original streams, all eight published packet leaves, 20 original input receipts and the earlier proof/decoder original records. It read the entire fixed HIA source, derived all 70 source declarations and their slots, and joined all 334 raw instruction records to the immutable whole object. It then checked every one of the six count-load/CMP/JB/UD2/shift/result-store groups against the original saved paths: 25 guard observations and 19 complete RAX-result/qword-store joins.

| Source result | Full count | Admitted count range | CMP | JB | UD2 | Shift |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| decode.g | shift | 32..32 | 18934 | 18938 | 18940 | 18942 |
| decode.upper | n | 1..32 | 18990 | 18994 | 18996 | 18998 |
| decode.depbit | dep | 0..31 | 19056 | 19060 | 19062 | 19064 |
| decode.selbit | sel | 0..31 | 19088 | 19092 | 19094 | 19096 |
| compensate.afterhigh | sh | 32..32 | 19685 | 19689 | 19691 | 19693 |
| compensate.rollbackhigh | sh | 32..32 | 19717 | 19721 | 19723 | 19725 |

The upper-bitmap check uses the full `n` count, not `n-1`. The entry guards give `1 <= n <= 32`, while each departure/chosen index is a u64 value strictly below `n`, hence at most 31. The other three sites use literal 32. All original trap-path records remain unchanged; the three anonymous constant-false instances are preserved without assigning unsupported per-site identities.

The distinct alignment UD2 at 19795 is connected to the saved full address phi, the exact `low8(a) & 7 = a & 7` projection, and both fresh-ZF branch paths. Its positive-conjunct route begins by indexing the complete condition array, then descends only through `bool_and` children. The numeric address guard establishes a nonwrapping qword span; it does not establish mapping, physical nonaliasing, memory permissions or access authority.

All eleven original sufficient premises are preserved verbatim in the full report and peer record. All 30 complete source/input afterreads matched the before-reads. The five original metadata-refusal records were read, not replayed. This independent method compares saved records and elementary integer intervals; it calls no HIA/CPU semantic engine, author checker, decoder, compiler, target, guest, loader or owner.

## Preserved first failure and bounded revision

The earlier reviewer `ff34b242` was invoked once and stopped as original `fa4742` exit 1 at an operation-label mismatch, after whole custody/raw binding. Its six-file failure packet remains immutable at actual-01 READY `e77c74efc60e15fbbe4d8573a4fd9ac35c848679`. It was not rerun or reclassified.

The new source `8d3d6503` only adds exact `48 B8 imm64` / `0F B6 C0` label correspondences with complete operands and saved write structure, uses a separate source filename and writes to fresh data-02. ROOT reviewed the complete forward/inverse difference and static preparation before gate `88f4be5905b2cc44c09a8dea137ec2b0d4e3fa45`. Immediate whole-source/recipe and fresh-path check `485bba` preceded the unique new invocation. Saved-file capture `bdce75` retained the original result/streams without invoking the reviewer again.

## Scope

This closes the independent saved-data review of the specified six-shift and alignment evidence under the unchanged original premises. It establishes no target execution, ordinary or atomic memory access, MFENCE effect, IRQ/signal behavior, concurrent/SMP behavior, exception delivery, or whole-kernel qualification. The author and earlier proof artifacts remain historical originals, and no ref was changed by this agent.
