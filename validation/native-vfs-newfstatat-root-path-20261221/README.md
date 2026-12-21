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

## Observed validation

| Check | Observed result |
| --- | ---: |
| Follow-up offline suites / unit tests | 18 / 466 PASS |
| Deterministic author checks | 4 PASS |
| A priori model fixtures | 14,715 PASS |
| Predicted publications / refusals | 9,353 / 5,362 |
| Predicted root-path / empty-cwd publications | 2,577 / 908 |
| New-source native calls / guest boots | 14,715 / 0 |

All 11,920 predecessor fixture inputs are retained. Exactly 25 formerly
unsupported valid root requests now publish metadata; one malformed-state
request changes to the retained state-validation error. The other 11,894
complete model results remain unchanged. The 2,795 added fixtures cover
length, descriptors, flags, capture, error ordering, state and overlap.
Expected-fixture SHA-256:
`2a16ca8c443f271ede5c6b9aa6475abf5c2e0f6a660b2c0cfb1d19022eee7508`.

The predicted rows are a priori model checks. Compiled execution is recorded
separately below; neither finite result is a universal proof. The original
434-test publication and the follow-up 466-test run retain separate identities
in [checkpoint.json](checkpoint.json).

## Source-bound native component execution

The frozen d03658cb publication passes all **14,715 actual native calls**:
**9,353 publications and 5,362 preserving refusals**, including 2,577 absolute-root
and 908 empty-cwd records. The campaign compares 196,330,050 complete request,
user and state bytes, 2,825,280 canary bytes and 1,346,832 stat-output bytes.
All refusals preserve every root; no successful output is used to author its
expected value. The same-oracle saved-trace replay checks 14,715 records with
zero additional native calls and is not a second independent oracle.

| Retained native artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Campaign report | 133,833 | `412acb1287427bd181cf6ecc1c0bc106d7d8f7417585fbd9977226d9a27b5ec2` |
| Native build report | 89,678 | `af234036bd24a8ec15572256da09ddec89460c22d6bb370c5a1386c7c9b94728` |
| Object | 41,696 | `cfffc17c7d6d3af71fe6bbfd9e5507f9158ff858ac036e46390bb06bd567b0ce` |
| Shared library | 50,400 | `e044559df7643b1efba20e35e0efb1d91085ef340a5304c1b13b93f5f1f2b1f2` |
| Compared object/linked/loaded text | 40,598 | `95908fb12f66f6734b180cd4f72da55a282102754199ada564b6ccf958d4f3ff` |

The report rereads 89 inputs, complete objects, libraries and loaded text.
An independent receipt reader rehashes the saved campaign, native build,
object/library copies, compressed traces, root blobs and manifest. The 3,066
root blobs represent 11,558,242 uncompressed bytes. The process exits zero
with complete durable logs. This ordinary-array component campaign executes
no guest, privileged operation, faultable usercopy or real Linux syscall.

## Separate Linux root-path reference

The explicit host worker passes **240 libc newfstatat calls** on Linux 6.18.64
x86-64 LP64: 222 successes and 18 expected EINVAL returns. Lengths 1..63,
AT_FDCWD, an invalid descriptor and a live regular-file descriptor, allowed
flags, high argument words and invalid low flag bits are covered. Successful
13-field metadata is compared with independently opened-root os.fstat;
host inode 2 is not equated with the HIA resident inode 3.

Two setup and one final os.fstat calls, source rereads and fixture cleanup
are recorded separately. These are not HIA calls, guest execution, whole-process
syscall tracing or pinned Linux 7.3.4 parity. See the
[reference method](../../docs/newfstatat-root-path-linux-reference.md) and
[complete reference report](linux-root-path-reference.json).

## Retained build blocker and test-only repair

The first new-image attempt, job `1a29868a124-d253-351b`, stopped during the
offline gate, before native image compilation. Python 3.14's mock_open exit
callback binding under ExitStack caused the output-report fixture to fail.
A concrete context-manager test stub replaces that version-sensitive mock;
production reference code and all HIA bytes remain unchanged. The repaired
33-test suite passes locally on Python 3.12 and 3.13 and in an explicit
Python 3.14.4 in-memory test overlay on ai395. The complete local workflow
then passes 466 tests again. The failed attempt is retained, not silently
rewritten as a successful build.

The second frozen-source attempt at `0bc74e9`, job
`1a298773e60-d253-35b8`, passes that repaired suite, then stops at the same
Python 3.14 binding incompatibility in the newly added root-path fixture.
Its 32-test contract now uses a concrete owned-file context manager and
checks that cleanup closes it on success and failure. That suite passes
on Python 3.12, 3.13 and a separate Python 3.14.4 in-memory overlay;
job `1a2987b3bc9-d253-35ee` exits zero with complete durable logs.
Neither frozen checkout was edited. Both failed attempts remain recorded
as failures before image compilation. A fresh frozen-source build is required.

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
has 12 boots and 308 completed returns, and its readonly campaign adds the
same counts. These three campaigns total 28 boots, 804 captures and 802 returns.
Twelve static campaigns pass 1,021
refusal controls without guest execution. See the
[cwd checkpoint](../native-vfs-newfstatat-resident-cwd-20261221/README.md).
None of these results qualifies the changed root-path source.

## Remaining work

Standalone component execution now passes. A fresh source-bound runtime after
the test-fixture repair, root-path guest execution and its runtime regressions
remain required. General
directories, dot/dot-dot traversal, trailing separators after regular files,
mounts, symlinks, arbitrary usercopy and whole-Linux workloads are not added.
A nonterminated 64-byte capture retains its length error.

`all_slash_root_path_runtime_qualified=false`,
`runtime_qualified=false`, and `full_linux_acceptance=HOLD`.
