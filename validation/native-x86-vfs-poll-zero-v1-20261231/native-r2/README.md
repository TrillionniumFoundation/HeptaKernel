# Native poll-zero R2 qualification

This revision repairs the duplicate function-scope SSA name found by the first real compiler invocation. The original failed R1 run is preserved in commit `dbfd82308e71b280a1ec910a857947b22e9c8e30`. The R2 leaf preserves the numerical contract and adds an explicit source-level uniqueness check.

The newly frozen 78-file input completed the source check and 39 synthetic contract tests. The actual native build completed 42 compiler processes and 14 native prelinks for 14 modules. The native run passed 216 HIA calls: 115 ordinary, 83 protected/raw-view calls, 5 retained-state calls, and 13 wrong-implementation witnesses. Five retained calls cover four transitions. All 216 observations passed saved replay; replay made 42 bounded static-decoder subprocess calls and no new subject calls or library loads. Original Linux source excerpts define the reviewed semantic boundary; this suite has no callable original-C translation unit and makes zero C calls.

The full immutable source history, forward/inverse source deltas, independent review, frozen input/tool identities, actual command records, terminal streams, build/run/replay reports, compiler journal, and replay execution journal are retained here. Raw libraries and observation payloads remain at the recorded ordinary desktop workspace while a separate byte-preserving artifact publication is prepared.

The shared production dispatcher and builder are not changed by this commit. Their exact candidate bytes are retained in the source history. Production integration and non-poll regression qualification remain the next gate. The default kernel image and full Linux acceptance remain unqualified by this leaf result.

## Text transport correction

The first publication commit `bd799c8db7534112acfbbf4bd7a5c399abcfee6b` contains eight incorrectly decoded ancillary text files. `text-transport-correction.json` records their incorrect and corrected identities. This revision restores the exact original host bytes from the already captured binary-read envelopes and verifies UTF-8 roundtrip length, SHA256, Git blob identity, and JSON/JSONL syntax. The actual native executions and the primary build/run/replay reports are unchanged. No qualification was rerun for this transport correction.
