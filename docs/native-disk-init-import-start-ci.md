# Standalone import-start CI

`.github/workflows/native-hia-disk-init-import-start.yml` independently qualifies
the three-object import-start graph. It runs on manual dispatch and relevant
pushes and pull requests. It uses the existing pinned checkout action, a Debian
native build environment, and read-only repository permissions.

The job reproduces the Core and kernel producers from their original pinned
Hepta commits, then reproduces the separately locked disjoint and subviews
provider compilers. Compact reproduction runs exclusively from the public
HeptaKernel release checkout at
`58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07`. Before that bootstrap, the job checks
the exact Git identity, original validator identity, all 53 release source
hashes, their frozen map digest, and the original lock. The unchanged release
bootstrap must reproduce that lock and return a released compiler qualification.
There is no candidate mode or current-source fallback.

The current consumer receives that fixed checkout through
`--compact-source-root`. Its builder copies and binds the historical release
source separately, runs the original validator, and measures the actual linked
graph using the current consumer stack checker. The original 65,536-byte
capacity and `3 * (C + 8) + 4096` policy remain in force.

The job executes the native build, a separate saved native verification, the
complete host campaign and a separate saved host replay as four fail-on-error
steps. It requires 2,600 component attempts, 2,599 normal returns, one expected
fault control and zero additional saved-replay subject entries. The compact
compiler's own qualification calls are recorded separately from component
calls. Guest executions remain zero and full Linux acceptance remains `HOLD`.

The artifact contains all producer/compiler outputs, native and host results,
complete observation streams, both release-source snapshots, current consumer
source copies, source receipts and command logs. Archiving runs after success or
failure; it does not replace a failed qualification with a passing summary.
The outer archive receipt records the byte size and SHA-256 of the complete
compressed payload. Saved verifiers preserve their absolute-path identity
requirements; downloading an artifact alone does not constitute replay.

The workflow definition is infrastructure for a future recorded CI execution.
Its static validation does not add native calls or imply that the GitHub job has
completed. The independently executed main integration result is retained in
[`validation/native-disk-init-import-start-main-20261221`](../validation/native-disk-init-import-start-main-20261221/README.md).
