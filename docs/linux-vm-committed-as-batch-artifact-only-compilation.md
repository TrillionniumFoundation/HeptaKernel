# Batch compilation with a complete artifact and bounded log exports

## Current status

This package contains an inactive collector and workflow for the already frozen Linux committed-as batch component. No Python AST or YAML parser, collector, source model, compiler, linker, native subject, library, provider, guest, or CI job was run to prepare it. The two new files retain their `.py.in` and `.yml.in` suffixes. Root controls activation and repository references.

The collector is `d002cf8de8f6b9bf59fc36e2d8b9d11f8b396a30`; the workflow is `0e9d2ebd4a6db079ec1b96557efc4aa5c0e46ce0`. The new contract is named `artifact-only-v1`. It requires the entire sealed gzip in the uploaded artifact and exports only four small original files plus an external descriptor to the job log. All five exports share the original 24 MiB base64-character cap. There is no split into multiple independently capped log groups.

The future collector's positive local receipt is `LOCAL_COMPILER_CHECKS_PASS`. Its descriptor and final summary can then say `ARTIFACT_ONLY_PREPARED`. Neither status establishes upload success or remote custody. The descriptor always has `remote_custody_complete: false`, with the artifact ID and ZIP digest left null. A later independent check must obtain the actual artifact and verify every byte.

## Why the transport contract changes

The previous policy workflow failed at its original log-export cap. Its full sealed gzip was 23,095,907 bytes and encoded to 30,794,544 base64 characters. The other selected exports brought that plan to 31,087,940 characters, exceeding the unchanged 25,165,824-character limit by 5,922,116. The original compiler child had separately retained a positive two-compile result, but the enclosing policy CI failed its export contract.

That history remains a failure: run 50007013365, job 154146894351, collector `f265aa5edd92bb43f6b7c61e78477c2d396cdbfa`. The source is not changed, rerun, or relabeled. Existing recovery reports retain its complete raw receipts and archive bytes. This new batch collector has a different, explicit transport contract; it does not change the old test's result or its acceptance conditions.

## Frozen batch prerequisites

The new collector uses the existing batch observer and original views compiler. It does not substitute a policy source, rebuild a compiler, or modify an import allowlist.

| Role | Frozen Git blob |
| --- | --- |
| Original batch observer | `6290864e2e3d2d776c5a132c0d50686367733417` |
| Bound batch observer | `5737ebc6e24f0efec23e8f7613f2b712fd6c3e13` |
| Actual compilation prerequisites | `d214af3d2a8c31718f0c788f8bf390e8f8421ab6` |
| Original 28-file observer source catalog | `700f07664e70dbd6539cbb4a782c8d9b1a9dffe3` |
| Bound-observer independent root review | `4c5801441948c6e82c8342bd78fcfaf8a7eaeb9f` |
| Original bytes restorer | `1c4428deba4c90d10159d0b0e405b1edd75a105e` |
| Actual source-model receipt | `e4fb7fcceb2940fa54acb4baad04000e01626f4f` |
| Actual saved-data review receipt | `83ed8d562d35443e62fb94042cefe3aee61011b3` |
| Actual saved-data parent CI receipt | `d683a6f4218e3307060bfcd7bb4230b2e3a36fe3` |
| Complete saved-data root custody review | `3a96df7e61b9dfcc336281c4ee5d6afcefbc92ae` |

The exact bound-observer review path is `validation/linux-vm-committed-as-batch-compile-bound-8180/independent-review.json`. The binding checks its schema, static-review status, empty blocking findings, original and bound observer identities, prerequisite identity, and complete one-literal inverse. The whole bound source must reverse to original 6290 by changing only the prerequisite SHA literal. Nothing is patched at runtime.

The source-model evidence comes from run 49992399812 / job 154098967413 at commit `03de08b14d90d0ab226c0074bc3fcc53174c263d`: 2,283 ordinary returns and three pre-entry alias refusals, 2,286 total attempts, with 22 model files in a 47-member original packet. These are historical observed counts, not new executions.

The saved-data review comes from run 50002147932 / job 154130770970 at `8442c78e9756073a6a75beee5c7b0d361b1468ff`: 40 original packet members, 27 source inputs, six raw evidence inputs, two review outputs, two original streams, two invocation receipts, and the parent receipt. The collector binds the real batch catalog's `fixed_child` and `original_raw_evidence` fields, its batch schemas, the full successful API/log evidence, all four original log exports, and the complete raw reports. It does not call the model or saved-data reviewer again.

## Original execution boundary

If separately activated after review, the collector permits exactly one original bytes-restorer child and one separately bound observer child. The restorer restores the original 43-file ordinary views toolchain and its original qualification receipt. All restored files remain mode 0600. The observer alone makes its declared private compiler copy mode 0500.

The only planned native processes are the two unchanged original views compiler invocations. Both receive the entire unmodified batch HIA source on stdin, use the original empty-PATH compiler environment, and retain the original 120-second timeout. The fixed compiler is 810,457 bytes with SHA256:

`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.

The outer restorer timeout remains 300 seconds; the observer timeout remains 600 seconds. There are no retries. The original source/profile/lock/effects/allowlist, helper loading, command-stream checks and object validation are unchanged.

The batch object has one declared export, `native_linux_vm_committed_as_batch_snapshot`, with readbuf/mutbuf parameters, four machine argument words, u32 result code 3, and effects 14. Its complete HIALVW01 metadata is 352 bytes: one 320-byte export record plus the 32-byte header, contract word 1, and no external imports or call relocations. The collector binds the original object's full text, full metadata and complete canonical tail. It does not map the object or execute an emitted entry.

## Complete, itemized evidence layout

The companion `expected-member-layout.json` enumerates every expected path. Existing original identities are included where known. Future compiler outputs, new observations and new archives have null identities; they are not fabricated receipts.

| Raw group | Expected regular files | Derivation |
| --- | ---: | --- |
| `run/inputs` | 70 | 59 fixed originals + nine actual binding/custody inputs + collector and workflow |
| `run/evidence` | 23 | 22 complete original model files + one original saved-review receipt |
| `run/toolchains` | 49 | 43 original toolchain files + original views report + four retained input copies + restorer report |
| `run/objects` | 66 | 60 saved input copies + original object + four compiler streams + observer report |
| `run/invocations` | 8 | Two phases, each with start/result receipts and complete stdout/stderr |
| `run/report.json` | 1 | New local parent receipt |
| **Logical original total** | **217** | All original files preserved with modes |

The observer's 103 allowed input paths are separately enumerated: the bound observer, original source catalog and prerequisite file; 28 original source dependencies; 22 complete model files; one saved-review receipt; and all 49 restored files. These are explicit category roots, not an expanded arbitrary input allowance.

Every saved input copy is compared with its initially read raw bytes. Every compiler stream is retained whole, including empty stderr. The saved object and both stdout objects must be identical. The observer's 60 copies include 28 repository dependencies, ten declared special copies and 22 source-model files. Its original 65-artifact inventory plus raw report therefore contains 66 regular files.

The outer packet contains 70 input copies, eight phase observations, the saved-review receipt and the parent receipt: 80 direct originals. Three complete inner gzip/manifest pairs add six members. The resulting outer archive has 86 members. Its inner archives have exactly 49 toolchain, 66 object and 22 model members. Expanding those three replaces six packet members with 137 original members, yielding all 217 logical originals.

These are conditional success-shape requirements in source. They are not counts observed from a new batch compile run.

## Unchanged archive and log limits

The original limits apply at each archive layer:

| Limit | Value |
| --- | ---: |
| Maximum regular members per archive | 96 |
| Maximum individual member bytes | 64 MiB |
| Maximum aggregate uncompressed member bytes per archive | 128 MiB |
| Maximum combined base64 characters for all log exports | 24 MiB |
| Log chunk width | 4,096 characters |

The original `inventory`, `decode_packet`, `export_plan` and `publish_original_bytes` definitions remain byte-for-byte unchanged. The new 217-file raw tree uses the existing fixed category inventory pattern; each category still passes the original bounded inventory helper. No flat 217-member archive is created, and the per-layer limit is not increased.

The total log cap is checked before any FILE/PART export marker is emitted. Original child progress is still forwarded under the unchanged subprocess code; it is not an additional archive export or a second cap. A large unexpected small receipt can still fail the same export cap. Failure handling retains the original evidence and never trims a report or trace to make a cap pass.

## Artifact-only transport and status separation

On a complete positive local path, the log contains exactly these five files, in this order:

1. `archive-manifest.json`
2. `run/report.json`
3. `run/objects/report.json`
4. `run/toolchains/report.json`
5. `transport.json`

All four original reports/manifests remain their exact first-read serialized bytes. They are not summarized or reserialized. The full `evidence.tar.gz` is deliberately absent from the log export list and is mandatory artifact content.

The external `transport.json` is written only after the complete gzip and manifest are sealed and fully compared with the pre-archive inventories. It is outside both the raw `run` tree and the sealed packet. It binds the gzip, manifest, parent receipt and four logged originals; it does not contain its own hash. The normal FILE header and final summary can identify the descriptor without requiring a recursive self-reference.

Its prepared status concerns local work only. It explicitly requires successful upload and a later full external readback. It records no guessed artifact ID, ZIP digest or successful remote custody. The workflow keeps the pinned upload-artifact action and `if: always()`, uploads the whole output directory, and strengthens `if-no-files-found` from `warn` to `error`. Successful return from the collector does not stand in for successful upload.

A later acceptance record must retain the actual API run/jobs/artifact responses, whole job log, ZIP digest and complete downloaded artifact. It must match the exact gzip, five log exports, all 86 outer members, all three complete inner archives, all modes and all 217 logical originals. The evidence must be recoverable from that uploaded sealed archive; it cannot depend on a surviving runner directory, regenerated JSON, a rerun compiler or unarchived source files.

## Failure handling

The original first-error/cleanup flow is retained. Phase stdout/stderr, start/result receipts, original child reports and all partial raw artifacts remain available. A child PASS stays a historical child report and cannot turn an incomplete collector into success.

A final export or readback failure removes the collector's own unverified parent receipt and, if this attempt created it, its external transport descriptor. It writes a distinct export-failure record under guarded BaseException handling. An already sealed packet may contain the earlier local observation; that fact is explicitly recorded and cannot override a failed job, missing final summary or export-failure receipt. The complete artifact upload is still attempted through `if: always()`.

On an earlier compiler or restoration failure, the new descriptor may say `COMPILE_FAILED_ARTIFACT_RETAINED`; the collector returns nonzero. If the descriptor or log export itself cannot be fully verified, it is not retained as an accepted prepared record.

## Exact derivation and current checks

The source relation contains 11 full collector literal replacements: the complete header and ten complete function definitions. Reversing them in reverse order restores every byte of original f265. Sixteen original complete definitions are unchanged, in their original order; no function is added or removed. The preserved definitions include all general IO/export/decode helpers and the entire original restorer verification.

Of the changed definitions, `archive` changes only its component schema; `run_phase` changes only the two invocation schema labels. The remaining changes adapt the real batch interfaces and member counts or implement the explicitly new transport contract in `main`. The workflow relation contains seven complete literal substitutions; its exact reversal restores the original 1c1dbb workflow. The repository/branch gate, pinned actions, clean-HEAD checks, Python flags, timeout, concurrency and failure upload remain.

The preparation read every one of 68 original input files directly from its fixed Git blob and matched full UTF-8 bytes, SHA256 and Git identity: 21,214,415 bytes. The two new source blobs were separately created and completely read back, bringing the prospective 70-source table to 21,317,403 bytes. This was text/data inspection only; it does not constitute Python syntax qualification or a collector run.

The old policy source and all frozen HIA, source-model, restorer, observer, compiler, lock and validator files are unchanged. Actual batch compile results, transport descriptor and remote artifact custody remain absent. Full Linux/runtime acceptance stays HOLD.
