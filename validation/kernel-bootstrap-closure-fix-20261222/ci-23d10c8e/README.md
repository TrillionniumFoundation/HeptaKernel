# Bootstrap closure repair: actual CI success at 23d10c8e

This package retains the complete raw job logs and GitHub API observations for the two successful jobs on commit `23d10c8e58541592baa07e37c2294c4965b53217`. It supplements the separately preserved original failed run and the local repair tests; none of those old outcomes are rewritten.

## Actual qualification

The [root-successor run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51017510295), job 157508924991, completed successfully. Its real user-views bootstrap reproduced all four 885,245-byte compiler generations at SHA256 `8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a`. The released lock check passed with 53 inputs and the original input digest `4f50e445fa0c904dd29626c15e43aa166613522538e9890b6f6be94d80ac24b1`. Qualification digest remained `3c6b736e22c157dfa2e0e5b021add3db5009846ffc2f53822f6eba2cd51bc2a0`.

Both native successor profiles were compiled twice and independently admitted: ordinary has 6 ABI records and 6 relocations; owned has 21 records and 38 relocations. Complete object identities and the real saved-verification output are retained in the log and report. This is two-object qualification, not a completed 103-object runtime link. These steps executed no native kernel calls or guests.

The [frame/resident run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51017510163), job 157508925273, also completed successfully. It compiled the full 26-object native host graph, ran 7,108 candidate calls and 6 old-route controls, compared 127,788,416 complete-root bytes and 2,731,776 canary bytes, and independently rechecked the saved trace with zero new native calls. Six explicit old-route controls for STAT/LSTAT on /, /// and //alpha changed from -95 to 0 in the candidate. This was host native execution: guest executions remain zero, runtime integration is false, and full Linux acceptance remains HOLD.

## Evidence and interpretation

The raw logs include exact commands, source tests, bootstrap output, object receipts, host results and saved verification. API responses retain the exact run commit, job step conclusions and uploaded artifact identities. The small summary is derived from these original bytes.

The root-successor log contains an expected FAIL JSON from the preflight test that deliberately withholds report.json from a test-only qualification child. That refusal test passed. The later real compiler qualification succeeded.

Artifact API metadata identifies the root-successor ZIP as 18,114,402 bytes / SHA256 782d71d4f27cac6213519c8d507680fa177d6bfae78807a670d958e8ff087990 and the frame ZIP as 215,853,969 bytes / SHA256 566089af8bee6dbd183c582e7948c2b18288305487ebe2679c25af98cb1ccab7. Those ZIPs were not downloaded or read back by this packaging operation. They remain separate GitHub artifacts. This archive retains the raw logs and API evidence only.

Packaging performs no compilation, source test, guest launch or saved execution. Every regular archive member is indexed with its actual byte length, mode and SHA256 and then reread in full. `readback.json` reports archive integrity, not additional kernel qualification.
