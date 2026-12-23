# 111-object paired-image planning boot candidate

This checkpoint preserves the exact source used for the 111-object candidate and its completed independent review. It extends the frozen 110-object predecessor; it is not a qualification of the current default runtime.

## Completed execution

The candidate retains all 110 predecessor objects and adds the image planner. The linked image has 111 objects and 147 external relocations. Its original complete stack analysis requires 65,056 bytes within the unchanged 65,536-byte budget.

Six actual QEMU boots cover PC and Q35 at 64, 128, and 32 MiB. Four execute the planner; two preserve the original refusal before planning. Read-only review checks the actual pre-plan arguments, all 1,024 plan bytes, all earlier roots and candidate pages, and the original domain and lease observations. Review and saved replay add no compiler calls, native calls, or guest boots. Physical copying and ownership handoff are separate steps.

The exact current runtime and guest artifact graphs are complete. The old 110-source snapshot differs from current main at eleven existing paths; this delivery does not overwrite those paths or replace the default runtime101.

## Evidence identities and publication

`original-capsule-summary.json` identifies the completed capsule, six-guest report, runtime report, saved replay, and the exact packer. `independent-review.json` and `independent-review.py` retain the completed independent checks. `source-delivery-manifest.json` binds the nine delivered source files.

The raw capsule is being transferred for a separate repository checkpoint. This source checkpoint does not claim that those raw archive parts are already present in Git. The original standard tar.xz is 27,589,860 bytes with SHA-256 `2270c74933d822e5ec936c262bafeb3da667d78e4abe23b926a870a347ef679b`. Standard XZ recompression reduces it to 14,630,248 bytes with SHA-256 `8fdcb284f2c81b7480b3e4ed8aa620b1ecb8ae85a11b365c82dd13de4fa7a131`; all 366,243,840 uncompressed tar bytes remain identical, SHA-256 `dc487284a4be4d732b12c5b9de3c6cf554489ad17c451a544714fa5ada87c1dd`. `recompression.json` records that byte-for-byte comparison.

The capsule records 16,655 original paths, with 13,378 embedded aliases backed by 2,154 unique payloads (357,326,811 bytes). A further 3,277 paths use the already-published ordinary planner capsule: restore that capsule with `tools/pack_task_pair_image_plan_evidence.py` and `validation/native-task-pair-image-plan-v1-20261222/raw-evidence.input-codec.tar.xz`. External references bind exact size, digest, and file mode; they do not authorize replacement by current-main files.

## Historical boundary

Thirty unique unavailable files occur only in recursive historical references: twenty-six obsolete nested reports and four temporary admission shared libraries, appearing in eighty-six references. They are listed explicitly in the capsule's `historical-gaps.json`. No bytes or test results are invented for them. The exact current 111-object inputs, outputs, objects, loaded images, and six guests are complete; full reconstruction or rerun of every obsolete historical directory is not claimed. The packer refuses missing current inputs or artifacts.

The full Linux acceptance remains HOLD. This candidate establishes boot-time image planning, not default integration, physical ownership transfer, multiprocess scheduling, or full Linux compatibility.
