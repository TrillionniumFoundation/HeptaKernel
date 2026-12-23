# B9 CI source-identity aggregation repair

This change repairs the final ordinary B9 CI report aggregation. The original GitHub run **51254000503**, job **158319922076**, at commit `11252038f5c0c07c87b8c1a8bfbf05d9566bbc32` remains **FAIL**.

## Confirmed failure

All nine recorded source/build/native/saved stages returned PASS. The final comparison in `tools/run_ext2_regular_fd_read_dispatch_v1_ci.py` compared complete source-identity dictionaries across two different schemas. The graph stores `path`, `bytes`, and `sha256`; the source/native/saved runner additionally stores `mode`. Consequently all 360 graph-row dictionary comparisons rejected the legitimate extra field.

The original artifact (ID `17631527316`) is 12,708,345 bytes, SHA256 `9b2f159a23b1d50cd0d87ab6cce941edee5f98d8e233dc4f87333bd18a39d026`. A separate saved-data reader validated all 4,344 regular TAR members and 71,405,342 payload bytes against their original whole-byte and mode receipts. All 360 shared path/length/SHA identities and their graph/native/saved snapshot modes agree. The 271 source-only records are a strict subset of the 366 native records, and the complete native and saved records agree.

The final campaign's `verify_sources` and `git_after` were **not reached** after the assertion. This repair does not execute those missing steps or relabel the original campaign.

## Exact repair

Only the CI helper and its synthetic report tests change. The new helper requires the exact graph and native source schemas, reads the saved graph input bytes and mode, checks the whole content against the graph receipt, then compares the full native row with the graph identity extended by that observed mode. It also rejects invalid member paths and symlink snapshots. It does not ignore the mode field or remove source binding.

The existing source/current-snapshot checks, source subset, complete native/saved equality, graph-report binding, library-load accounting, stack policy and execution counts remain in place. All 21 other CI helper functions and all 20 existing test methods remain byte-for-byte unchanged. No graph builder, native harness, compiler qualification, workflow or original report changes.

## Actual regression scope

Mac job `1a2a1918017-d253-1098e` exited 0 using the already installed Python 3.14.3_1. Eleven focused report tests passed, including 15 new synthetic subcontrols. The exact old assertion was also executed against all 360 original saved graph rows and rejected them; the repaired binding accepted the same unmodified rows and snapshots. Four separate changes to actual path, length, SHA or mode records were rejected.

Subprocess and dynamic-library operations were blocked during this regression. It performed **zero** HIA compilations, decoders, gates, subject-library loads, native calls, guests or child processes. Synthetic report counts are fixtures, not new subject execution credit. The complete original `validate_reports` was not replayed with rewritten or relocated report paths.

The first local regression, job `1a2a18f38bb-d253-1094e`, remains FAIL: system Python 3.9.6 rejected the unchanged existing `zip(..., strict=True)`. Its complete 9,785-byte stderr is retained. The candidate source was not changed to accommodate that interpreter; the successful run used an installed compatible interpreter.

The original ZIP, all diagnostic requests, authoritative terminal states, complete streams, extraction member readback, candidate before/after identities, and both local attempts remain preserved. Complete raw publication follows this small source repair checkpoint. No workflow was manually rerun, dispatched or cancelled, and no new hosted PASS is claimed.
