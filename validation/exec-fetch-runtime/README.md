# HIA init-file acquisition: source and execution checkpoint

The default boot now calls `native_disk_init_exec_fetch` for bounded acquisition of `/bin/init`. The source implements stat/read request construction, a 65,536-byte file-size limit, full-width result checks, and the original phase/count/size publication boundaries. The retained parser, ELF admission, page preparation and user-entry objects remain unchanged.

**Publication status: local campaigns passed; complete archive publication is pending.** The execution service disconnected after all six component archives had been closed and read back. This directory currently publishes the source checkpoint's execution summary and the exact identities of those local components. It does not yet contain their payloads or a completed portable replay capsule.

## Completed local execution

All guest campaigns used ELF32 image `40dd9e04698a26066d4e04452598241ea066209ab8b12be458291116b0f37d16` (2,371,088 bytes), from the frozen r3 build report `c6287ff2d7f93a03bb4e7eece262441848f013e7fafa7bc7de435bd4e3669d06`.

| Campaign | Actual execution | Complete user returns |
| --- | ---: | ---: |
| Default PC/Q35 matrix | 12 boots | 308 |
| Additional init acquisition refusals | 10 boots | 0 |
| Retained positional-vector-v2 matrix | 8 boots | 246 |
| Total on the same image | 30 boots | 554 |

The ten additional cases cover missing init, a directory, an oversized file, an empty file reaching ELF refusal, and a corrupt first data block on both boards. Root readback separately checks all 120 recorded memory dumps for those cases, the immutable loaded text, the complete private acquisition state and the original disk/snapshot bytes. That review adds no executions.

The host campaign passes 319 calls: 22 execute the retained ext2 parser and 297 use an explicitly labelled controlled parser. Full-root comparisons total 1,359,052,288 bytes. The exact-image synchronous stack check has a 20,032-byte bound, a 64,192-byte requirement and a 65,536-byte reservation. Its 48 rejection controls and five positive controls pass.

## Preserved implementation and input identities

The final link contains 78 unique native objects. All 77 predecessor objects are byte-identical, totaling 2,264,744 complete object bytes. The added caller object is 10,832 bytes with 9,308 bytes of native text. Assembly boot text decreases from 4,790 to 4,666 bytes; static request data decreases by 82 bytes. These sizes are code-provenance measurements.

The build declares 355 repository inputs. A separate readback of 41 build reports finds all 347 recorded repository path/SHA-256 identities in that declaration without a missing or conflicting identity. Original compiler validators remain unchanged. This is a finite check of recorded identities, not arbitrary file-read instrumentation or a proof of compiler correctness.

The 21-file source manifest is `b3a890cb72f9fc4a26a893e06671d75f2623d85c491e55df3126116d56a28f36`. Seven additional regression entry points still asserted 77 objects; this source publication corrects each strict assertion to 78 and leaves its remaining guards unchanged. Those seven files are outside the 355 build inputs and do not change the executed kernel image. **Their entry points have not been rerun after that edit.** The completed matrix above must not be described as execution of those additional campaigns.

## Closed local components awaiting upload

[closed-components.json](closed-components.json) preserves the independently fetched Git metadata blob `a72535c8937cb71a75fa1a74e16973f09406e273`. It records these components under the stated workspace checkpoint directory:

| Component | Complete original members | Original bytes | Compressed component bytes |
| --- | ---: | ---: | ---: |
| runtime-r3 | 5,881 | 191,152,012 | 20,942,924 |
| host-r5 | 416 | 14,287,529 | 2,387,704 |
| stack-controls-r2 | 197 | 43,153,960 | 4,118,360 |
| fetch-guests-r2 | 2,060 | 175,208,495 | 7,346,136 |
| default-guests-r1 | 2,298 | 216,097,976 | 13,101,524 |
| piov2-guests-r2 | 1,775 | 166,686,226 | 7,360,500 |

Together they contain 12,627 original members and 806,586,198 bytes. Their archive and original report SHA-256 identities are retained in the metadata. **Metadata cannot reconstruct the raw payloads.** Recovery must read the closed archives, verify all indexed members, assemble the complete portable capsule, and publish its original bytes. No completed final-capsule verification is claimed here.

[publication-checkpoint.json](publication-checkpoint.json) records the measured local results, scope, original report hashes, independent readback limits and seven exact test-entry edits. It is a publication-stage summary, not an original execution report.

The separate [FIONREAD Linux reference](../owned-fionread-linux-reference/README.md) already has its complete capsule and portable verifier; it supplies no execution credit to this HIA startup image.

General `execve`, process replacement, arbitrary filesystem behavior, SMP and complete Linux compatibility remain open. The build still reports `BUILT` and `runtime_qualified: false`; full Linux acceptance remains **HOLD**.
