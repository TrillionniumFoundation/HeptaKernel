# First request frame reduction: complete actual local static failure

Exact six-file candidate: 9ec4739d72aa1a2f7bf71f12f9d19fbb11808990. Source SHA-256: 8c2bf9cf0de5d65a4992a31d3dad613b81d2d752425ef4fcd4201168bf9e3771. The original request failure is separately preserved under default-task-domain-vm-request-compile-b9be2405-failure.

## Actual result

The command ran from 2026-12-15T07:13:05.650759+00:00 to 07:13:58.652539+00:00 and exited 1 after 53.00192638199951 seconds. It reused exact original released producers from artifact16845441569/source bed88c86; new producer bootstraps were zero. It bound all192 required source inputs and preserved all four whole provider object identities. Original compiler/gate native execution occurred; subject-library loads, subject calls, physical operations and guests were zero.

All eleven complete export bounds were retained. Ten passed. Preparation improved from C21,192 / required67,696 to C20,008 / required64,144. Validation improved from C22,120 / required70,480 to C20,504 / required65,632. Validation still exceeds the unchanged65,536 budget by96 bytes. Factor3, reserve4,096 and external CALL8 are unchanged, so C must be at most20,472. The native report remains FAIL.

The new critical validation path passes through the original map provider. Complete original state initialization remains C20,328 / required65,104. The changed caller object SHA-256 is7c33f47a5cd034c18eb401096af8d2b686333b03cd8b1c9c78a85e78efba82e5. The full original failed library is240,312 bytes, SHA-25622db12bd685fbbc14e1ed629fb9fd4f49e57c715a0c4e0f0c046ca7788dea5aa. These failed-graph hashes do not authorize host behavior.

## Complete original evidence

The archive is5,667,984 bytes, SHA-256 a776549abd5a808b58708a397387ee96a3dc07a1f9f913b9d65e147b7131052d, preserved as11 ordered parts. It contains all1,281 original payload files /49,358,202 bytes plus its manifest:198 exact source snapshots, every complete or partial native output, actual command/stdout/stderr, full stack and read-only diagnostic, original materialization records and the complete unchanged original producer ZIP. Every member was read and verified, and all parts were reassembled byte-for-byte.

command.json, native-report.json and standalone-stack.json are complete direct copies. complete-manifest.json.gz identifies every archived original. root-static-diagnostic.json contains data-only original-library prologue reads; no machine code was modified or executed by that diagnostic.

Initial workspace materialization and first archive-part delivery hit filesystem capacity. The partial new materialization was removed only after its paths matched the expected reconstruction set; the zero-byte first part was removed only after matching the original archive prefix. Reconstruction and final delivery used available scratch space. delivery-recovery.json retains this interruption, and the complete original archive remained unchanged. The first failed source-preflight attempt is recorded separately in the prior evidence commit.

Independent source review9c3b1bcb and author review485ce475 found the declared source transformation consistent, while retaining the actual stack failure. A subsequent candidate inlines the unchanged single-use work-borrow wrapper; it requires its own complete source binding and actual stack result. No known-failing9ec remote job was started. Full Linux acceptance remains HOLD.
