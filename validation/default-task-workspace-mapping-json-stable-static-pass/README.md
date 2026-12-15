# Workspace mapping: JSON-stable provenance and complete static PASS

The first complete mapping build in `9e8498b` produced valid objects and passed all 11 export bounds. A subsequent from-disk verification failed because provenance recorded transform pairs as Python tuples while persisted JSON decoded them as lists. The exact three mismatches and both source identities are preserved in [binding-fix.json](binding-fix.json).

The fix is one construction line: `changes=[list(pair) for pair in changes]`. The complete inverse reconstructs the original builder. Strict equality remains intact; no comparator, source check, HIA module, provider object, call graph or stack budget was relaxed.

## Actual fresh qualification

A fresh complete build returned exit 0 in **62.645021962998726 seconds**: **28 compilations, six original gates, six complete objects, 16 records, six relocations, 11 complete export graphs, and 5,312 metadata bytes**. A separate `--verify-report` invocation read the saved report from disk and returned exit 0 in **13.06784585499554 seconds**. [native-command.json](native-command.json) preserves both closed commands; [native-report.json](native-report.json) is the complete original report.

All six object identities match the first complete mapping build. Both mapping exports retain C=20,360 and required stack=65,200 under the unchanged `3*(C+8)+4096 <= 65536` policy. All five providers are checked against full original reference builds. No ordinary mapping entry was called by this qualification. Original compilers and gate-owned fixed native loader execution are part of the complete static pipeline; zero subject entry calls does not mean zero native execution in that pipeline.

## Complete originals and predecessor failures

The **6,514,828-byte** tar.xz (SHA-256 `52910d5a62e7de05c80105764eea60a03b226f5c5218002c28e484c283cfc1ac`; Git blob `b7b0a6ea73d7e7a0997ed967ce4928c7af517f13`) contains **4,524 payload files / 129,985,499 bytes**. The 13 ordered parts in [parts/index.json](parts/index.json) retain every byte and regular-file mode. Included are all five original compiler producers, complete source/native outputs, closed build and disk-verify commands, root preflight attempts and the original model-preparation failure. All parts, complete archive, modes, embedded manifest and exposed records were read back.

The first model-preparation failure is independent of the JSON provenance failure: four expected-error rows require the raw6 EINVAL correction. That separate source correction and later pure-preparation result are not granted ordinary native qualification by this commit. [first-prepare-failure.json](first-prepare-failure.json) retains the original failure; [root-observation.json](root-observation.json) distinguishes the observations.

The earlier native compilation PASS and its later persisted-verification FAIL remain distinct. This commit closes the persisted-readback source issue with a fresh complete build and fresh from-disk PASS. Ordinary host mapping behavior, physical CR3/leases/zeroing, retirement and full Linux acceptance remain open. Overall status is **HOLD**, `full_rewrite=false`.
