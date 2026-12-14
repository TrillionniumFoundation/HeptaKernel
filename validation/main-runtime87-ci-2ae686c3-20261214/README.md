# Main runtime87 complete CI observation: 2ae686c3

[Run 49377033399](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49377033399), attempt 1, and [job 151977580479](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49377033399/job/151977580479) completed successfully for source `2ae686c3fb7ebea54d5c58483dc6008b838fdec0`, tree `909d2a72a8d306faa6c6219d9058dec1bad31ea0`. This collection preserves the complete decoded job log, exact final receipt, all 141 JSON observations, workflow source, ordered target inventory and Actions metadata. The collector executed no subject and moved no ref.

## Exact execution

The job ran on 2026-12-14 from **20:26:42 to 22:32:04 UTC**, lasting **125 minutes 22 seconds**. All 34 API-reported steps completed successfully.

The aggregate runtime step ran from 20:35:38 to 22:28:47 UTC, lasting **113 minutes 9 seconds**. Its source workflow lists **71 unique Make targets**, in the exact order retained in `target-inventory.json`. The source command matches both raw-log echoes at lines 1996–1997. The separate positional-provider gate passed afterward, followed by the final receipt and artifact upload.

This is the **default runtime87, 71-target campaign**. It is separate from the **runtime98, 97-target** candidates at 8e6/4ae and does not qualify those sources. The original receipt keeps `full_hia_rewrite_complete: false` and `full_linux_acceptance: HOLD`.

## Original receipt

The final schema is `heptakernel.coordinated-runtime-ci-receipt.v1`, with status `OBSERVED_AFTER_COMPLETE_RUNTIME_MATRIX`. It reports **87 native objects**, 86 preserved predecessor objects, 64 preserved VM dependency objects and 406 source inputs. The reported boot-stack requirement is **65,056 of 65,536 bytes**, retaining the minimum multiple of 3 and the 4,096-byte reserve.

The image is 2,428,000 bytes, SHA-256 `d76c78aba7e085125d89c64ae3cf592641620a7225e207f2337d77f6c9e37f8f`. The build-report SHA-256 is `257221f7a7f5ef05065a2f9838d36e3dae3146c062069c35d963eee251e11ee3`.

Anonymous-start and paging-start host/binding counts are retained exactly. Their host subcampaigns explicitly report zero guest executions; those figures must not be relabeled as guest counts. Repeated printed observations are retained without summing them as additional execution credit.

## Evidence identities

| Item | Bytes | SHA-256 |
| --- | ---: | --- |
| Complete decoded job log | 281568 | `435c638aebfed335deed5e778641e7f47fdd2d5ea33b70880dbb275057993dde` |
| Exact extracted final receipt plus LF | 1480 | `a7359f33df39d3d5485ad570c0a3cac3d964bc15919dd05b56ec2e62a1c17207` |
| Runtime artifact, ID 16818155477 | 874,320,185 | `a35cf541633ec69d5b91f2e8e49f9bb912eab402acde2666188dc6b0f384d85b` |
| Qualified QEMU artifact, ID 16806641501 | 24,526,894 | `d54f03e81c17c9736d089e457d189614b54f3c9cdbf4710d85eb4fbad677f155` |

The source workflow Git blob is `eb21f03ed512f62afdcd392b5cd7269986a81841`. Its complete text and SHA-256 are retained in `workflow-source.json`.

Artifact sizes and digests agree between the Actions API and original upload log. Links and expiration times remain in `artifacts.json` and `summary.json`. **This collector did not independently download either ZIP or rehash its members.** The receipt's 406-source assertion is preserved without claiming an independent source replay from those archives.

## File integrity

`manifest.json` binds every other evidence file by byte length and SHA-256. `job.log` preserves the complete timestamped decoded API response. `ci-receipt.json` is the original extracted JSON text plus one LF. `log-observations.json` retains all observations and their original line positions without aggregating duplicates.

`timing.json` retains every API step timestamp. `target-inventory.json` lists the 71 ordered targets and separate later gates. Original run, job, artifact and commit JSON are preserved. No runtime98 result or unrelated execution has been substituted for this successful runtime87 source.
