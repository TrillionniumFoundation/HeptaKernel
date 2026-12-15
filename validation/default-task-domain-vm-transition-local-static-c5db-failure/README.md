# c5db R2 complete static failure and original execution evidence

Source: `c5dbcc5575e814807cdb9715975d95c014b3a900`. The third local full execution completed in 166.14748884399887 seconds, exit 1. All 44 compilations, 8 original gates and 15 complete export bounds were obtained and reread. Thirteen bounds pass; transition prepare C=20952 requires 66976 bytes and validate C=20984 requires 67072 bytes. Both exceed the unchanged 65536-byte policy. There are zero graph-analysis failures.

The full linked text was decoded and all 221 HIA function bodies (71 caller functions) matched the complete source call order. The remaining critical path is public entry → vt_map_at → vt_map → vt_map_run → vt_transition_exact → original anon_map → valid_book → read_state. R2 reduced each required capacity by 3552 bytes relative to efcb, but has not qualified either new export.

The 8771544-byte complete tar.xz archive has SHA-256 `1c1106f373309cb52700b432006044f88d0ed17525cc688e7a45dd1597ccea44`; concatenate the 17 ordered binary parts according to parts/index.json, validate the whole archive, then verify complete-manifest.json.gz and each payload/mode. It contains 3208 payload files / 85479250 bytes, including 233 exact source files and all 1868 third-run native outputs. Original producer ZIP bytes are already retained in the efcb complete archive identified by the manifest; the actual materialized original producers were reused, not newly bootstrapped in this local execution.

The archive also preserves the earlier second run's full 1091 ENOSPC partial output files and four command files under distinct names. That 62.809287398999004-second exit-1 run never produced a final stack result. The first interrupted run remains in its separately pushed archive; unknown termination details remain unknown.

Cold run 49507815562 / job 152414445164 independently failed with the exact same 20952/20984 bounds and critical addresses. Its original 170791-byte complete log and API records are included here. Artifact 16864597304 is 27071491 bytes, API digest `89a5e14ef0d68a3607c11873e4aa195c44d83d82770754a2d8afc29550e73de3`; the outer ZIP has not been downloaded by root and is not claimed as inspected.

No subject or guest was invoked in these compile-only runs. The original compiler and gate loaders executed. All eight ordinary host object pins remain PENDING; no failing object is promoted to a behavioral qualification. Fixed stacks, complete providers, checks, rewrite flag and global HOLD remain unchanged.
