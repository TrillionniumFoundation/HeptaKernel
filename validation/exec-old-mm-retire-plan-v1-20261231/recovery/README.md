# Publication recovery after executor replacement

The original retirement candidate completed its source checks, two original compiler invocations, 24 owned-byte cases, whole-archive restoration and published-part restoration before the executor disconnected.

The disconnect occurred during inert reads of publication metadata for Git upload. All thirteen complete archive parts and the five candidate source/document files were already exact Git blobs. Recovery commit `35cbf157ad135fd68c43e29221221aa30455be59` retained them with the original publication identities and completed process observations.

The replacement executor recovered the same archive, restored all 658 files and their modes, and recovered all 34 original publication payloads. Every recovered payload matched both its original SHA-256 and original Git blob identity. The identities were not weakened or replaced. Exact original reports reconstructed from preserved bytes and deterministic metadata remain historical records of the original operations; reconstruction does not execute those operations.

`publication-byte-recovery.json` records the comparison. This directory preserves the recovery source, expected identity list, original observed parts-restoration result, actual new recovery commands and their outputs, and the complete new archive-restoration readback.

The recovery performed zero source checks, zero compiler invocations, zero generated-subject executions and zero guest executions. Its only executed operations were Python file/archive readers and the unchanged original restoration script. The first restorer transport error remains separately preserved in the original archive history.
