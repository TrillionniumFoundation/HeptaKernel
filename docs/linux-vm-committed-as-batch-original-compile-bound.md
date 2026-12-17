# Bind the existing Linux committed-as batch evidence to the original compiler observer

## Deliverable and scope

This source-only package binds an existing successful batch source-model run and its separate successful saved-data review to the previously reviewed two-call original-compiler observer. It creates a compact prerequisite document and an inactive bound observer. It does not run the observer, restore tools, compile HIA, invoke a saved-data reviewer, create a workflow or change a repository ref.

The original observer remains `6290864e2e3d2d776c5a132c0d50686367733417`. The new `tools/check_linux_vm_committed_as_batch_objects_bound.py.in` differs at one module assignment:

```python
PREREQUISITES_SHA = None
```

becomes:

```python
PREREQUISITES_SHA = 'efc9e39d6859b819c5dedd61abdbddc43b81ee9d01f499efe53dcf39fdb20210'
```

This digest identifies the complete 2,942-byte `compatibility/linux-vm-committed-as-batch-compile-prerequisites.json`, Git blob `d214af3d2a8c31718f0c788f8bf390e8f8421ab6`. The bound observer is 35,244 bytes, Git blob `5737ebc6e24f0efec23e8f7613f2b712fd6c3e13`, SHA256 `2b55d561eabcd2ccad4cd477a6e691d227368607d5a5b2e82ddd62cb0b889434`.

The complete inverse substitution restores every original byte. All 16 complete top-level definitions remain byte-identical, including the 12 shared definitions and all four batch-specific definitions. Imports, process commands, helper selection, source and ELF checks, final readbacks and failure cleanup remain unchanged. The inherited module docstring still describes the historical pending template because this revision deliberately preserves all text except the one assignment; the new adjacent prerequisite document records the now-existing evidence. Both original `.in` files retain their original bytes and pending history.

## Existing actual evidence

| Stage | Original run and job | Original raw receipt | Scope |
|---|---|---|---|
| Original batch model | Run `49992399812`, job `154098967413`, source `03de08b14d90d0ab226c0074bc3fcc53174c263d` | `e4fb7fcceb2940fa54acb4baad04000e01626f4f` | 2,283 source entries and returns; three pre-entry alias refusals; 2,286 attempts |
| Independent saved-data review | Run `50002147932`, job `154130770970`, source `8442c78e9756073a6a75beee5c7b0d361b1468ff` | `83ed8d562d35443e62fb94042cefe3aee61011b3` | All 2,286 saved records checked; complete original 4,572-event attempt ledger compared; no new HIA execution |
| Parent saved-review CI | Same saved-review run | `d683a6f4218e3307060bfcd7bb4230b2e3a36fe3` | One original saved-data reviewer process, exit zero; complete 40-member archive |
| Root custody review | Retained raw API, log, archive and source evidence | `3a96df7e61b9dfcc336281c4ee5d6afcefbc92ae` | Complete original material custody; no model or numerical-review rerun |

The raw saved-data report has schema `heptakernel.linux-vm-committed-as-batch-saved-data-review.v1` and status `SAVED_DATA_NUMERIC_REVIEW_PASS`. Its `original_model_receipt` exactly identifies the original model bytes. Its complete-readback flag is true, its original-JSON/trace-modification flag is false, and all ten execution counters required by the unchanged observer are zero. Runtime activation and genuine accounting observations remain false; full Linux acceptance remains `HOLD`.

The original model records 17 source inputs, the same unmodified `17640f77dd5ccaeb1a67042ca2006145cf1b286d` core, a 2,000,000-step limit, depth 32, one original source-parser call and zero private-export calls. These are historical observations from the frozen model receipt; this package does not repeat them.

Retained official run/jobs/artifacts JSON was read for both stages. Both runs and their only jobs are completed successfully, with all ten listed steps successful and matching source commits. The outer GitHub artifact ZIPs are identified by official metadata only; this binding did not download or independently hash those ZIPs.

## Complete original evidence layout

The prerequisite paths are relative to a future, separate evidence root:

- `source-model/` contains exactly the original 22 regular files: 17 source snapshots, four non-report model artifacts, and the raw model report.
- `source-model/inputs/tools/check_linux_vm_committed_as_batch_source.py` is the same original driver snapshot already included in those 22 files.
- `saved-review/report.json` is the complete original saved-data review receipt. It is a twenty-third evidence-root file, outside the exact model directory.

`validation/linux-vm-committed-as-batch-compile-bound-8180/evidence-plan.json` lists all 23 relative destinations, complete byte/SHA256/Git identities and original archive members. No source, model report, case stream, receipt or ledger is reconstructed or reserialized.

The model's original 47-member inner archive is `34fa15bfdf46525e19a58a1be12f079a5fe971cd`, 1,203,248 gzip bytes. Its exact base64 transport is retained in the source-model evidence tree and also occurs verbatim at `evidence/evidence.tar.gz.b64` inside the successful saved-review archive. The saved-review inner archive is `701183da957b212d3a0f8cf3e9979c0557089c34`, 2,989,564 gzip bytes and 40 regular members. Every observed member mode is 0600.

This binding independently decoded the two fixed data archives, checked their complete gzip identities and CRC/size, regular USTAR headers, checksums, names, modes, padding and payload identities, and matched the full model inventory and raw reports. All 17 original model source snapshots also matched freshly fetched complete repository blobs. The inner `cases.jsonl.gz` payload was hashed as opaque original bytes; its numeric contents were not replayed here. Full log-export reconstruction and checked-record arithmetic remain attributed to the cited prior custody/numeric reviews.

## Checks retained for a future compiler-only run

The source catalog `700f07664e70dbd6539cbb4a782c8d9b1a9dffe3` remains unchanged: 28 fixed files and 1,320,099 bytes. This binding freshly read those files and the actual model driver, totaling 29 paths and 1,368,723 bytes. The source remains `ef5b80a8861c05dd3da110f24e3698f73291370f`; its original ABI remains `fee55e93d13d4cc925b67927df5a7eb27d45e4b6`.

The observer still requires the original one-export views ABI: readbuf24/mutbuf8, four machine words, u32 result, effects14, contract1, one complete 352-byte HIALVW01 metadata record, no imported provider and no external CALL relocation. Source structure remains five functions, 31 blocks, 87 typed value lines, one unit line and six local calls. No checked-shift effects, compiler lock, profile or allowlist is changed.

The retained restorer is exactly `1c4428deba4c90d10159d0b0e405b1edd75a105e`. Its existing schema, 43 ordinary compiler files, one original qualification report, four input copies and final restore report remain intact. It still binds the original 262 regular archive members and 698 logical identities. The original 810,457-byte compiler must have SHA256 `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.

Only a separately reviewed future invocation can reach the existing two original58c compiler calls. Both calls retain source stdin, an empty PATH, the original 120-second limit and no retry. Their complete stdout objects must match, and the existing closed ELF/metadata checks and complete source/toolchain/stream/output rereads remain in place. No linker, VM compiler, bootstrap, original model, provider, emitted-object entry, native library or guest path is added.

## Remaining boundary

There is no new collector or CI workflow in this package. No original archive/member/log limit is enlarged; in particular, the existing 24 MiB log cap remains unchanged. A later transport can preserve complete artifact bytes without changing that cap.

The existing policy compiler CI failure is not reclassified by this batch binding. The two successful batch evidence runs are distinct. No actual batch compiler result or object is asserted here: future compiler receipt and object slots remain absent until a separately reviewed execution produces them.

All current work is generic text, JSON metadata and byte-identity checking plus source-only file creation. Python AST/import, candidate execution, original HIA parser/model, fixture enumeration, compiler/linker, native/provider/library/guest, CI activation and ref changes are all zero. The result does not establish a live CPU mask, synchronized RAM snapshot, SMP synchronization, batch publication, kernel authority or complete Linux behavior.
