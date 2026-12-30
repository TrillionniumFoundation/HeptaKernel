# in_aton R2 source qualification

The R2 source repairs the private byteorder helper's missing trap effect and adds a dedicated author regression check. All numerical instructions, control-flow edges and memory accesses are unchanged. The public ABI remains a readonly view, two physical words, effects mask 10, and a u64 result.

## Actual completed source checks

The complete 4,207-byte HIA source has SHA256 37ad5e8ae9f3232580e0bce4c0e7b748b010a0fcfc15f92239f04522d3f00704. The fixed typed-parser donor functions remain byte-identical. The additional checked-shift pass checks all three checked shifts across the two functions. Its negative control reconstructs exactly the original 4,203-byte source and directly observes the specific missing-trap refusal, rather than relying on a generic template mismatch.

The unique author check, job 1a2c4cb62a2-49c7-1c38a, exited 0 with complete 273-byte stdout and empty stderr. It accepted four complete declared templates and rejected seven structural controls. The full report is retained at validation/native-linux-in-aton-v1/source-r2/author-check.json (15,111 bytes, SHA256 a3b4bd0ed600421535042efde55da043b7dba33baab472ce580fa755e66611a2).

The unique R2 source campaign, job 1a2c4cd0a9b-49c7-1c3b4, exited 0 with complete 297-byte stdout and empty stderr. It completed 1,112 interpreted calls: 1,102 ordinary, three invalid-shape, four reused-source and three numerical wrong-variant calls, with two caller updates. It observed 9,552 source loads, no stores, maximum call depth two and a maximum 8,296 interpreted instructions. Thirteen independent literal checks passed. The full report is validation/native-linux-in-aton-v1/source-r2/source-evaluation.json (4,451 bytes, SHA256 0e51ab7e72a26977eac5645fff82eee5e7c8dde5f3e7a645fd19085a02a3323b).

The complete source journal is retained in the R2 workspace at source-r1/source-observations.jsonl: 822,629 bytes, SHA256 bf614643d2b92b399e765f487b09e58c47875c1109681035df2aeef5c2462cd8. The caller-update file is 531 bytes, SHA256 b6b7ef5888d520f7cef83f9753fb55cabda6b64e2ce8093ec10d8d648cf4fd5b. These full journals are local retained evidence pending the later combined native evidence publication; this source-stage commit publishes their exact identities and the two complete reports.

## Preserved initial failure and next qualification

The earlier R1 correct build failed at its first subject compiler invocation, returning exit 2 with empty compiler streams. Its original build report remains unchanged: 1,823 bytes, SHA256 fb1fed16b1bb0a9ecd18cef9602d7ae703a813ac413f3c19f1e56aa99e499aca. The inferred internal effect-check refusal is a source-analysis result, not an observed internal exit status. The old source and failed build are preserved in their separate workspace and Git history.

This R2 source qualification records zero compiler, original-C, native-library and guest calls. A fresh R2 snapshot must rebind the C-reference and native harness to these exact source identities before a new build. The earlier C-reference preparation and native harness source remain historical until that rebinding is published. The preparation-stage wording in docs/native-linux-in-aton-v1.md describes the earlier source-writing stage; this qualification note records the subsequent actual author and interpreter runs. Default runtime adoption and full-Linux acceptance remain unchanged.
