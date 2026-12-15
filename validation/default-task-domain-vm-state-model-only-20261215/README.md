# Domain VM-state: three Python model attempts

This package preserves two interrupted attempts and the successful third attempt. It does not qualify an HIA object, a native host component, a guest, physical page ownership, a live page-table update, or a Linux syscall. Compilation and native/guest execution counts are zero throughout these model attempts and their packaging.

## Observed outcomes

| Attempt | Observed outcome | Last saved phase / complete result |
| --- | --- | --- |
| 1 | Exit 137; SIGKILL_CAUSE_UNCONFIRMED | Constructed 4,461 rows; independent inventory retained 429 complete rows and a 1,301-byte fragment for row index 429. |
| 2 | Exit 137; SIGKILL_CAUSE_UNCONFIRMED | Constructed 4,461 rows; stopped while spooling complete roots after generation. Recorded peak RSS after generation: 536,368 KiB. Retained 7,875 complete, matching gzip blocks and an incomplete case archive. |
| 3 | MODEL_ONLY_PASS, exit 0 | Completed the storage-adapted campaign and all 4,461 independent row recomputations, all complete-root comparisons, and all original literal/count assertions. |

The third attempt ran locally from 2026-12-15T05:24:24.825014+00:00 to 2026-12-15T05:25:41.095252+00:00, lasting 76.270215904 seconds. Its peak RSS was 72,572 KiB, including 44,932 KiB recorded immediately after campaign generation. These measurements do not establish the cause of the earlier SIGKILLs.

Before the third process was launched, one read-only hash check could not create an exec process during an executor outage. That event is retained separately and is not counted as a fourth model attempt. No remote model workflow ran in parallel.

## Exact successful scope

The original eight model/case source files are byte-identical before and after the third run and match the first two attempts' saved inputs. Their complete source files, original import closure, and identities are retained.

The verified matrix contains 25 categories and 4,461 rows: 269 init, 2,403 check, and 1,789 stage_check. It contains 9,191 root arguments, 2,636 root reuses, and 6,555 distinct logical root identifiers. Twenty-eight modeled roots changed. All other required complete roots, tails, refusal behavior, and readonly transitions were compared as bytes.

The result distribution is 976 zero results, 779 -EINVAL, 80 -EBUSY, 2,608 -EIO, eight -EOPNOTSUPP, and ten -EOVERFLOW results, represented in the original journals as full unsigned 64-bit values.

The seed is the exact saved 32-byte cases.DEFAULT_SEED, hexadecimal:
3182cd40b576f90d6148cf45273f0840a4dce7c05a12b3a2b507ce937569fd06.
It is not a claim that a later native harness used that same seed or produced the same inventory.

Stage acceptance is only consistency of supplied data. The report keeps stage_commit_authorized=false and actual_activation=false. Direct and transitive model import paths are explanatory model paths, not independently observed calls to HIA providers. No physical address in any fixture is dereferenced.

## Explicit container adaptation

Attempt 3 used the reviewed run_model_only_disk_suite.py: 26,000 bytes, SHA256 605af066b7930a98cb91c5cd172608342d90b680d676594a01817fd2d0592887. It calls the original Suite constructor, add method, and campaign function with an explicit temporary factory that replaces only the original empty rows/states containers. The original class is restored in a finally block. The report records storage_adapted_campaign=true and unadapted_campaign_execution=false.

The disk-backed sequence preserves append order, integer indexing, repeated iteration and length. Its root mapping preserves insertion order and complete get/set/membership semantics. The full original eight source files and every literal assertion remain unchanged. This is not an unadapted campaign execution.

Each root is saved in at most 4 KiB compressed content-addressed blocks. Reuse accepts a block only after complete decompressed bytes equal the incoming chunk. Every restored root is checked as a complete byte sequence, and retained-root continuity compares all previous and next bytes; hash equality alone does not establish continuity. The successful store contains 9,184 blocks, 4,006,404 compressed bytes and 11,042,144 complete uncompressed block bytes. All 4,461 case rows and their complete input/output roots are retained and replayable as data.

## Primary successful records

- vm-state-attempt-3/report.json: 12,839 bytes, SHA256 f78747e7c2a2c22f57fefec2f4e4f04bc5f714e079dfbe82865cf132538e1ab1.
- vm-state-attempt-3.stdout: 10,945 bytes, SHA256 3270c86c2f81b0ff78842d4f5381ebd0b3b7d2aac1ab8d0d299aada829d88bb5. Its parsed JSON equals the full report.
- vm-state-attempt-3.stderr: zero bytes.
- All command, execution-result, exit-code, source-before/source-after, seed, case, block and recomputed inventory records are preserved.

The earlier failure archive remains intact: attempts-1-2-complete.tar.xz is 4,229,332 bytes with SHA256 1b1f1b812820f1d6fb91f15fed2854efee9d71317c54733411ab91c7d35be49d. Its original 7,919 payload files, 7,920 archive members and complete manifest are preserved; neither its fragments nor either original FAIL report is rewritten.

## Transfer package

all-attempts-complete.tar.xz contains the complete original attempt directories, source copies, original reports/logs/commands/exit statuses, complete root block store and cases, all three auditor versions, diffs/static reviews, and the previously verified failure archive. The full manifest is included both as JSON and deterministic gzip. Every tar member is reread and compared with the original full bytes and mode.

delivery-parts/index.json gives ordered binary parts no larger than 512 KiB, every part's SHA/size, and the complete archive identity. The producer rereads the parts in order and compares every byte with the original archive while recomputing its full SHA. The short delivery-receipt.json and core-files-manifest.json permit transfer of the primary small records without creating thousands of individual Git blobs. The raw original directories and inventories are retained locally.

Packaging imports only the Python standard library and treats all files as data. It adds zero model, compiler, native or guest calls. No archive member is imported or executed. All qualification outside this Python model scope remains pending.
