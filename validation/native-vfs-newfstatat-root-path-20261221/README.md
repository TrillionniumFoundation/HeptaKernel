# Bounded all-slash root newfstatat

Date: 2026-12-21.

The HIA pathname resolver now selects the fixed resident root for a captured
absolute name containing 1..63 slash bytes followed by NUL. Absolute root
selection ignores signed-low32 dirfd, including invalid and regular-file
descriptors. It reuses the immutable-root emitter and preserves the canonical
graph, namespace, execution-pin, active-writer and output checks.

## Source binding

Only `nfat_path_resolve` changes in the standalone component; all 26 other
functions remain byte-identical. The integrated frame retains 72 of its 73
functions. Removing the exact delta recovers the complete frozen
`b83547170fa662664b949d0a1e85c1751815fe98` component and frame.
Deterministic author checks bind the component, frame and usercopy ABI without
changing usercopy HIA bytes, boot assembly, public roots or the six-word ABI.

| Current source | Bytes | SHA-256 |
| --- | ---: | --- |
| Standalone component | 56,635 | `a5f25131fc7ae9a755a32025e32e1797729cd999b4ff1680ec087f0fa14c76d4` |
| Integrated frame | 160,632 | `3b39c55491cd1e379b5bb16aa58b29da483040a6719bc625ab7cd672941b0d1c` |
| Unchanged usercopy HIA | 170,186 | `d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e` |

The independent 144-byte root record has device 1, inode 3, two links, mode
040755, size 96, block size 4096 and zero remaining fields. This is admitted
resident-namespace metadata, not host-root attributes. Identity 3 never
addresses a regular-file slot, which would overlap the pin region at 8992.

## Observed offline checks

| Check | Observed result |
| --- | ---: |
| Offline suites / unit tests | 17 / 434 PASS |
| Deterministic author checks | 4 PASS |
| A priori model fixtures | 14,715 PASS |
| Predicted publications / refusals | 9,353 / 5,362 |
| Predicted root-path / empty-cwd publications | 2,577 / 908 |
| New-source native calls / guest boots | 0 / 0 |

All 11,920 predecessor fixture inputs are retained. Exactly 25 formerly
unsupported valid root requests now publish metadata; one malformed-state
request changes to the retained state-validation error. The other 11,894
complete model results remain unchanged. The 2,795 added fixtures cover
length, descriptors, flags, capture, error ordering, state and overlap.
Expected-fixture SHA-256:
`2a16ca8c443f271ede5c6b9aa6475abf5c2e0f6a660b2c0cfb1d19022eee7508`.

These are source/model checks, not compiled execution or a universal proof.
Exact per-suite receipts and source identities are in
[checkpoint.json](checkpoint.json).

## Explicit guest preparation

The metadata entry accepts `--root-paths`. Its default cwd plan remains
byte-identical. Root mode replaces exactly two identity rows per variant,
preserving 47 rows per variant and observation-storage boundaries. It plans
eight root requests across four PC/Q35 boots, using one, two and seven slashes.
The full 1..63 range is covered offline.

Input-only `fill_word` supplies seven slashes and a NUL through the existing
sixth u64 plan word. Independent expected-page construction and separately
packed metadata do not consume native or guest results.

| Planned quantity | Default cwd plan | Root-path plan |
| --- | ---: | ---: |
| Boots | 4 | 4 |
| Captures / completed returns | 188 / 186 | 188 / 186 |
| newfstatat / all metadata requests | 106 / 132 | 114 / 140 |
| Empty-cwd / absolute-root requests | 4 / 0 | 4 / 8 |
| Stat records / bytes | 88 / 12,672 | 96 / 13,824 |

Two terminal calls do not return. All values in this table are planned,
not credited execution.

## Separate predecessor evidence

Frozen b835471 has 11,920 actual component calls and its own independently
verified 101-object image. Its metadata campaign has four actual boots,
188 captures, 186 returns and four cwd records. Its separate normal campaign
has 12 boots and 308 completed returns. Seven static campaigns pass 446
refusal controls without guest execution. See the
[cwd checkpoint](../native-vfs-newfstatat-resident-cwd-20261221/README.md).
None of these results qualifies the changed root-path source.

## Remaining work

Fresh compiled component execution, a fresh source-bound runtime, root-path
guest execution and its runtime regressions remain required. General
directories, dot/dot-dot traversal, trailing separators after regular files,
mounts, symlinks, arbitrary usercopy and whole-Linux workloads are not added.
A nonterminated 64-byte capture retains its length error.

`all_slash_root_path_runtime_qualified=false`,
`runtime_qualified=false`, and `full_linux_acceptance=HOLD`.
