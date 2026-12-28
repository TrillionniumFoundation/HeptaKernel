# Production anonymous configuration v1 evidence — 2026-12-28

This delivery retains the complete original native component run, a separate root saved replay, and the assembled production caller candidate. Source and contract are described in [the design note](../../docs/native-disk-init-anon-config-v1.md).

- `native-evidence.tar.xz`: original 296,380-byte archive, SHA-256 `9c0aebd1fba202a001ec119e356a262fe1ca518772b977c77bef79d81d481413`; all 190 regular members are indexed in `native-manifest.json`.
- `caller-evidence.tar.xz`: source derivation, assembly object, commands, complete logs/disassembly and frozen six source files; indexed in `caller-manifest.json`.
- `root-replay.json`: independent execution-free replay of 246 production calls and 7 compiled incorrect controls, checking 31,590,624 before/after bytes.
- `root-review.json`: source identities, durable process status and explicit qualification scope.

The native test records 14 successful initializations and 8 repeated-live-root refusals. The candidate source derivation permits exactly three reversible edits and assembled with exit code 0. No default runtime selection or complete production guest claim is part of this batch.
