# Original commit-policy compile CI: export failure with preserved raw observations

The official run **50007013365**, job **154146894351**, at source commit **47b8e69a3a80c31c96f5b4aef069ccae96b6a700** ended in **failure**. Its full original job log and run/jobs/artifacts API responses are preserved without reserializing them.

The failure is in the parent evidence export: `whole log export would exceed fixed bound; complete artifact retained`. The upload step succeeded. No export FILE/PART markers appear in the complete job log. The existing encoded-log cap was not changed and no workflow, restorer, observer or compiler was rerun for this review.

## What the original log establishes

The original restorer printed PASS for 44 restored files with zero compiler calls. The original observer printed PASS for two original compiler calls and reported a 12,320-byte object, Git blob `d1a94a94793f36511af734295a28a832e2d574a0`, SHA256 `b429023d8a2067fd6fcb6600f3159c58ba095bfa9a6abce50824b13b59745f20`. It reported zero linker, VM compiler, native subject and source-model calls.

The parent recorded one process start for each phase, exit code 0 for each, and elapsed times of 0.314679 seconds for restoration and 0.314536 seconds for the two-call observer. These are original parent observations retained in the raw stdout summary, not newly measured times.

The two child stdout files are recovered from their exact JSON log payloads plus LF. Their byte counts, SHA256 values and Git blob identities match all three fields recorded by the original parent: restorer 92 bytes / `f1467dd03b7f42a0eb53380798c777f5ff1c7d4c`; observer 317 bytes / `b0e2f7d6301dea1b2f6e07a32321d25e5711fca2`. The raw parent summary is saved as an observed stdout payload, not relabeled as an on-disk parent report.

## Evidence still pending

The artifact API identifies **17095656114**, 69,277,655 bytes, with ZIP digest `9331cb3c9930be04a33ba331f729cea05606c22016645a30a2c807a4ba89b6ae`. The download tool returned a reusable ZIP file reference. This package does not contain or claim complete ZIP-byte verification, inner archive recovery, an original observer report, complete compiler streams, or original object bytes. The API digest is an API observation until checked against the actual ZIP.

The child PASS summary is not substituted for a full original report or independent object/ABI/text review. The parent explicitly reports that the archive may contain a pre-export observation receipt and that the original child reports are historical and unmodified. The official CI conclusion remains failure.

## Scope

Only existing GitHub data was read and preserved. This batch introduces zero model, reviewer, compiler, linker, native subject, provider or guest executions, moves no refs and changes no original source, profile, lock or capacity. A later retrieval can add the original artifact and independent byte review as a separate evidence increment while preserving this failure history.
