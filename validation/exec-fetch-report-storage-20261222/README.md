# Exec-fetch predecessor report storage

The 78-object exec-fetch layer duplicated its complete 77-object predecessor in JSON while retaining the complete predecessor file. This change reads the fixed output/usercopy-runtime/report.json, checks its exact canonical path, byte length and SHA-256, and parses the same byte buffer. The actual usercopy schema, COMPILED status, output directory and all three 77-object inventory lengths must match. The required storage marker rejects old inline layouts.

The original full predecessor verifier still runs before the original coordinator verifier. Every remaining source, snapshot, object, ABI and loaded-text check stays in place. VM64 inline data and all existing external consumers remain unchanged. Historical reports keep their original bytes and verifier.

## Validation

The frozen candidate passes 12 new reader controls and 10 existing exec-prepare controls. Its unchanged original 77-object verifier replays 478 source bindings without compiler or native execution. All 13 compiler profiles and 430 recorded source entries are unchanged. Independent AST review proves only the declared storage edits. After integration, the actual isolated CI commands pass 32 inventory tests, 12 fetch-receipt tests and 10 prepare-receipt tests. The archive contains complete candidate controls; integration-evidence.json retains complete integrated CI logs and independent review.

The report-size serialization measurement changes 14,696,947 bytes to 7,257,386 bytes. This does not establish a peak-memory improvement or runtime qualification.

## Fresh runtime requirement

R5 compiled all 101 objects and wrote two ELF files before SIGKILL. It did not finish the complete link, image or stack validation. Its sampled process-tree peak RSS was 671,776 KiB; the cause of termination is not established. A separate fully read-back 60,012,828-byte archive retains all 22,259 R5 files. The detailed failure receipt is included in integration-evidence.json.

R6 has started with 554 frozen source inputs. Only the exec-fetch Python helper differs from R5; all 142 HIA source inputs are unchanged. The full original build, stack and saved-readback gates must pass before default PC/Q35 large-directory guests. This source-control publication does not qualify a complete runtime or close the Linux rewrite.
