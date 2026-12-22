# Default-runtime large-directory consumer: source and fixture checkpoint

The new consumer requires the existing complete 101-object default runtime report, validates it with the original verifier, and uses the unchanged user program, machine runner and observation code. Its PC/Q35 paths are intended to exercise 66 syscalls per board. This checkpoint has **zero new HIA compiler executions, native provider calls or guest boots**; the complete image and actual guest runs remain separate gates.

The independent four-MiB ext2 fixture expands the root to 270 one-KiB blocks. Existing `bin` and `vfs` entries move to logical blocks 268 and 269, preserving the complete ten-entry inode/name/type counter. The three required payloads total 11,521 bytes and match independent debugfs stat/dump observations. A read-only e2fsck pass returns zero. Fixture-only mode never starts the native runtime build or a guest.

## Verified source behavior

The existing inventory suite passes all 32 tests. Its original test functions remain unchanged; one new controlled regression reproduces and fixes a late-readback failure that could previously leave `PASS` plus an error. Exceptions now force `FAIL`, revoke final qualification/readback flags and preserve recorded execution counts. These explicit Python mocks receive no native or guest credit.

The new entry accepts matching 101-object counts and refuses 100, 102 and mixed counts before output creation. Make adds exactly 13 lines and preserves the original runtime prerequisite, all thirteen compiler arguments and QEMU binary binding/fallback. The workflow's Make list, requested-target list and count all equal 83. All 27 shell blocks pass syntax checking and its inline Python compiles.

The old late-refusal observation, intermediate missing-support failures, previous fixture and successful fresh fixture remain separate immutable evidence. [summary.json](summary.json) records the four source identities, independent-review receipts and fully read-back archive identity. The source/fixture archive is retained in the working evidence collection and is not a repository binary attachment.

Actual default-image and guest-matrix qualification remain pending. Full Linux acceptance remains **HOLD**.
