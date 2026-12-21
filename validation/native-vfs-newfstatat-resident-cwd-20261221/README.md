# Fixed resident-root newfstatat metadata

Date: 2026-12-21.

The native HIA component now selects the immutable resident namespace root for
empty-path `AT_FDCWD` requests with `AT_EMPTY_PATH`. Both NULL and a captured
NUL pathname are covered. This root belongs to the fixed resident namespace,
not to a mounted filesystem or an open directory descriptor.

## Ownership and exact publication

The independent 144-byte oracle defines device 1, inode identity 3, link
count 2, mode `040755`, uid/gid/rdev 0, size 96, block size 4096, blocks 0,
and zero timestamps, padding and reserved words. Size 96 describes the fixed
namespace record, not the backing ext2 root size. Metadata is clockless and
immutable; file contents, descriptor occupancy and execution-pin epoch do not
alter it.

Root identity 3 is deliberately outside the two canonical file-inode slots.
The HIA entry branches to `nfat_cwd_emit` before canonical inode addressing;
the emitter reuses the retained word writer. All 25 other component functions
and 71 other previous-frame functions are byte-identical. The public roots,
six-word machine ABI, effect mask and ordinary graph capacities are unchanged.

## Completed source and native host checks

| Observed check | Result |
| --- | ---: |
| Offline test suites | 13 PASS |
| Offline regression tests | 360 PASS |
| Deterministic author checks | 4 PASS |
| A priori model fixtures | 11,920 PASS |
| Actual fixed-root host publications | 908 |
| New native calls credited | 11,920 |
| New guest boots credited | 0 |

The 17 root-contract tests include an independent stat record, pure source
emitter evaluation and canaries. The ten frame-integration tests preserve the
saved-register contract and request/state roots. Pure emitter evaluation uses
an abstract word writer; it is not compiled execution.

The existing 10,864 fixture inputs remain byte-identical. Exactly four prior
empty-cwd expectations change from `-95` to success; 1,056 new fixtures cover
cwd ownership, state independence, error ordering and publication boundaries.
The exact inverse recovers both complete frozen `1a5da05` component and frame.

## Source-bound native execution

The frozen `b83547170fa662664b949d0a1e85c1751815fe98` component now passes
**11,920 actual ordinary host calls**: 6,776 complete publications and 5,144
expected refusals. The 908 fixed-root publications match the independent
144-byte record. Complete roots contribute 159,033,570 compared bytes;
canaries contribute 2,288,640 bytes, and successful stat records contribute
975,744 bytes. All refusals preserve every request, user and state byte.

The retained report rereads 89 source/tool inputs and the executed object,
shared library and complete loaded text. Saved replay checks the same 11,920
records but adds no native calls and is not an independent oracle. This is
ordinary caller-owned-array execution, not user-copy or guest execution.
Report, compiled-build, loaded-text and artifact-manifest identities are in
[checkpoint.json](checkpoint.json).

The initial new checkout was rejected before execution because cone-mode
interpretation corrupted its copied non-cone sparse patterns and a shared
partial clone omitted promisor flags. Restoring those flags and exact
non-cone patterns reconciled 77 absent out-of-scope files; all 22 published
files were verified and the previous frozen checkout remained unchanged.
The failed launch and its successful bounded repair are retained.

## Fresh runtime image built and independently verified

The frozen `b83547170fa662664b949d0a1e85c1751815fe98` checkout now builds
the complete **101-object** runtime and rereads **548 source inputs**. A
separate `--verify-only` process passes on the saved report and confirms
the report bytes and clean source revision remain unchanged. These checks
execute no guest and do not set aggregate runtime qualification.

| Retained artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Runtime `report.json` | 38,798,135 | `9b21d35a1cf14aac2627ff2e9d9f22ff4b748a3403ab1378e0c9450975935686` |
| `guest.elf` | 2,520,224 | `d6eef5cfc0068126650c9bcea6b25512529ff772e53cc2d1447d956d3cc6382d` |
| `guest32.elf` | 2,514,896 | `4f04e0be3c8dc4f03bb10246fce076e2aac43174ef65a39b4febdb274ef68940` |
| `artifact-manifest.json` | 11,108,917 | `c6a7716c11a1a5164a53d1ef868278b2cb1cde3a5ebe1fdab078e5ea345a85bd` |

The checkpoint retains both completed job identities and their terminal
durable-log receipts. The metadata guest campaign and seven static-image
checks have started against this new image. Their in-flight work receives
no completed execution or control credit until its results are read back.

## Guest qualification pending

Two existing guest slots become cwd successes without increasing the 47 slots
per variant. The four-boot **plan**, not an execution receipt, contains 188
captures, 186 returns, 106 newfstatat calls, 132 metadata calls, four fixed-root
publications and 88 complete stat records (12,672 compared bytes).

The previous frozen `1a5da05` runtime's actual native and guest evidence remains
separate. It does not qualify these new component bytes. Source hashes, test
receipts, the isolated-author launch failure and its corrected explicit import
bootstrap are retained in [checkpoint.json](checkpoint.json).

`fixed_resident_cwd_runtime_qualified=false`, `runtime_qualified=false`, and
`full_linux_acceptance=HOLD`. General directory descriptors, `chdir`, mounts,
symlinks, arbitrary user-copy transport and full Linux compatibility remain
outside this increment.
