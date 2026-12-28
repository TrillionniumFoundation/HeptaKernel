# Native cold memory-commit component — 2026-12-28

The new HIA entry `native_disk_init_memory_commit(readbuf, readbuf, mutbuf) -> u64` calls the existing memory-admission entry with the same views. A complete 64-bit zero result publishes phase 2 at startup bytes 48–55; every other result is returned unchanged. The original admission, memory-map, E820 and reservation objects remain byte-identical.

## Qualified native result

The third native attempt completed successfully: 199 coordinator calls (61 real-provider and 138 controlled-provider cases), 51 direct original-provider calls, and 8 actual compiled incorrect-owner executions detected. These are 258 explicit HIA entry invocations. The run made 18 HIA compiler invocations and 9 native prelinks. It started no guests.

The real-provider set includes 12 successful cases, 39 provider refusals and 10 shape refusals. Two replay refusals are included in those 61 coordinator cases. Controlled cases cover full-width status decisions and returns. All eight incorrect owners are compiled and executed; the retained evidence shows their rejection.

The independent saved-data reader completed with a permanent audit hook denying dynamic-library loading, symbol lookup and process execution. It checked all nine native build reports, complete guarded roots, loaded-code identities and all negative records, with zero new subject calls. The positive trace covers 837,493,200 root-observation bytes and 48,000 guard bytes. Its 194 deduplicated blob objects contain 57,772,480 original bytes in 240,034 compressed bytes.

## Stack result and integration boundary

The actual six-object entry has a 13,912-byte transitive stack bound, 928 bytes above the retained admission entry. Including the boot caller's return address gives 13,920 bytes. The existing 20,272-byte execution/parser path remains the maximum, so the unchanged policy requires 64,912 bytes within the 65,536-byte boot stack.

This is the component bound plus a conditional insertion analysis. Final integrated ELF bindings, all four stack proofs and guest qualification belong to the subsequent runtime composition. The production default remains runtime102 and whole-Linux acceptance remains HOLD.

## Complete evidence

`memory-commit-evidence.part-000` is the complete XZ-compressed tar archive, not a sample. The index records 3,476 regular-file members and 56,519,979 stored payload bytes. SHA-256 of the 488,300-byte archive is:

`6fa7bef05da4c6200787f7fe81de8a707a46b2ada9d71d4ead0bd6693ad9e3e5`

The compressed manifest binds every member's original size, mode, SHA-256 and source path. Archive creation reread every member and compared it with the source bytes, then rechecked each complete source-directory membership.

The archive retains all three native attempt directories, controllers and frozen input snapshots; both source-fix records; the compiler diagnosis; complete saved replay; actual stack analysis; and the selected durable request, launch, exit and stdout/stderr receipts. The first attempt's duplicate block-value name compiler refusal and the second attempt's final JSON serialization failure remain failures. Only the third attempt is qualified.

Convenient separate files provide the native summary, independent replay and stack summary. The complete native report, roots, blobs, original object graphs and raw logs are inside the archive. Original runtime101 and its compiler qualification dependencies remain external, hash-bound prerequisites; this archive does not claim a standalone replacement for those prerequisites.

## Original execution receipts

| Work | Durable job | Result |
| --- | --- | --- |
| Native attempt 1 | `1a2bbe1efcf-49c7-618c` | Failed compilation |
| Compiler diagnosis | `1a2bbe3801d-49c7-61d7` | Completed |
| Native attempt 2 | `1a2bbe5f063-49c7-6237` | Failed final report serialization |
| Native attempt 3 | `1a2bbe83a84-49c7-629d` | Succeeded, exit 0 |
| Independent saved replay | `1a2bbea75fb-49c7-62f3` | Succeeded, exit 0 |
| Actual stack analysis | `1a2bbf11a6e-49c7-63e9` | Succeeded, exit 0 |
| Archive construction and readback | `1a2bbf8cd35-49c7-654d` | Succeeded, exit 0 |
