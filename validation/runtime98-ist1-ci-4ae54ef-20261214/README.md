# Runtime98 IST1 static CI success at 4ae54ef

The original [run 49393941277](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941277), [job 152025330907](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49393941277/job/152025330907), completed successfully for source [4ae54efdf34ccb95401f1f1810d31331fe3efb00](https://github.com/TrillionniumFoundation/HeptaKernel/commit/4ae54efdf34ccb95401f1f1810d31331fe3efb00). This directory preserves the complete decoded job log, API snapshots, every printed JSON observation and final CI receipt. It does not change or execute any implementation or test.

## Observed result

The job ran from 2026-12-14 21:12:53 through 21:38:53 UTC, exactly 26 minutes. The complete 98-object native image was built and the retained static campaign rejected all 59 controls: 19 shared and 40 HIA publication controls. The legacy assembly-prefix control count is zero for the actual `hia-fault-publish-v1` path.

| Measured property | Result |
| --- | ---: |
| Initial IST1 hardware frame | 176 bytes |
| Capture bound, printed control summary | 208 bytes |
| Publisher transitive bound, printed control summary | 2,216 bytes |
| Fatal transitive bound | 3,808 bytes |
| Maximum stack, including initial frame | 3,984 bytes |
| Required reservation, `3 * 3984 + 4096` | 16,048 bytes |
| Fixed reservation | 16,384 bytes |
| Guest boots in this static campaign | 0 |
| Altered image executions | 0 |

The final `heptakernel.disk-init-fault-stack-ci.v2` receipt was printed at raw log line 1809 after the workflow re-read the runtime and controls reports. Its successful step is independently recorded in `jobs.json`. This run proves the first nonreentrant IST1 static capacity and binding checks only. Nested faults, fault recovery, the complete runtime98 guest matrix and full Linux acceptance remain unqualified; `runtime_qualified=false` and `full_linux_acceptance=HOLD` are retained. Compiler-qualification host calls elsewhere in the log are separate from this campaign's zero guest count.

## Exact retained identities

The unmodified decoded API log is 199,632 UTF-8 bytes with SHA-256 `dee1db1d49e41b25a3140aa9761fdaa0119fabb699c0b884d26f808379dca775`. All 57 printed JSON observations are indexed with original line spans and hashes in `log-observations.json`; the original log remains authoritative.

The receipt records:

- Runtime report: 35,695,422 bytes, SHA-256 `5abb30e73ed1da9473d4098d1b675440c126addee5ca36ac3c81cc609739ba5b`.
- Controls report: 162,338 bytes, SHA-256 `acc06d4cf3f1ceaf2d60c84d240b251b19400510c64b9885fc6ce5de9741188a`.
- Artifact [16811728373](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/actions/artifacts/16811728373): 544,712,456 bytes, API/upload-log SHA-256 `6147fd9558290dae082880e45214ddc3d5e27e6ece4dbba142b965a1a16b5729`.

The artifact identity agrees between the API and upload log. This collector did not download the ZIP or independently rehash its report members. The printed report identities are observations from successful CI, not a separate artifact-member readback.

## Earlier failure and source readback

The earlier [8e6 job 151974351332](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49379607604/job/151974351332) remains a failure, preserved by [c5963ed](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c5963ed27a53bdb60b5821420f287ac76d3b454f). It passed the static campaign but rejected the v2 controls report because its receipt assertion expected v1.

The workflow was independently fetched at the successful source. Replacing only its v2 schema string with v1 reconstructs the complete earlier workflow byte for byte. The test and checker Git blobs are unchanged. Independently hashed checker and ABI source bytes match the receipt. The table is in `source-readback.json`.

This result belongs to source 4ae54ef and this run/job only. It neither relabels the old failure nor promotes the independent runtime98 ext2 workflow. All files are logs, JSON or Markdown. No refs were moved and no subjects were executed during collection.
