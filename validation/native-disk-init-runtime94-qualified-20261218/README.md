# Runtime94 paging activation qualification — 2026-12-18

Source `78e406b69b839ae5133cd40a5f8eed0489d45afe` (tree `12bd4b894315238fbe879468be2256a084f613b7`) passed the unchanged seventeen-campaign paging-activation workflow and its exact final aggregation on ai395. The sole durable job `1a288928a48-774e-4e46` completed with exit 0, complete durable output and confirmed terminal publication. It used 8GiB, 200% CPU and nice 10; peak child RSS was 841,232KiB.

## Native runtime and completed scope

The image contains 94 native objects, preserves the 93-object predecessor and has 24 direct assembly CALL sites. Its three original bootcall metadata contributors retain 2,656 bytes, eight records and five external calls. Both ELF encodings were built freshly and independently read back.

All 17 focused campaigns passed: the 1,154-call host suite; 368-entry production transport; 98-control new binding suite; historical bindings with 81/68/62/62 controls; CR3-refusal; four stack suites with 48/40/57/19 controls; fatal-stop paths; normal, single-init-process exit and readonly execution; and 105 bounded aggregate checks. The aggregate-control fixture has eight objects and grants no complete-image execution credit by itself.

There were 38 actual guest boots: 12 normal, six single-init-process exit, 12 readonly, four fatal-stop and four CR3-refusal guests. The normal/process/readonly groups executed 766 syscalls and completed 760 returns. These process results establish their recorded init-exit cases; general scheduling, process ownership, wait/reaping and signals remain outside this qualification.

| Stack | Measured maximum | Required by original policy | Reserved |
| --- | ---: | ---: | ---: |
| Boot |20,320|65,056|65,536|
| Fault |3,984|16,048|16,384|
| Syscall exit |55,984|172,048|262,144|
| Callback completion |55,984|172,048|262,144|

Every requirement retains the original three-times-maximum plus 4,096-byte reserve policy.

## Exact evidence

`qualification-report.json.xz` losslessly decompresses to the complete 40,342,508-byte original CI report, SHA256 `b1c6b603d474c3276964d9f5991442291bed998af5b310c0768eac7ff61d70c2`. The 477,388-byte compressed object has SHA256 `cdc4c3fd3d547943525ffa57d4b4d6d0509942d7f2b8123ea86ecac652c9c8b6`. Agent and root readbacks independently matched the compressed and uncompressed identities.

The original observation, campaign, copy and terminal receipts are preserved without rewriting absolute paths. The observer runner only records existing results; it executes no new proof or guest. The complete raw runtime and guest outputs remain on ai395 at the original paths in those receipts; this compact publication does not claim to archive every raw output.

This metadata publication also retains the already-published standalone descriptor-start component from parent 86546fc9. That component is not wired into the runtime94 image. Its subsequent integrated runtime95 has separate obligations.

The full current-image runtime matrix is still a separate gate. Full Linux acceptance and the complete HIA rewrite remain HOLD. Earlier failed attempts retain their original statuses.
