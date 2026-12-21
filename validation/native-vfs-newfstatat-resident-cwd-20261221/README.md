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
| Source-bound metadata guest boots credited | 4 |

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

The checkpoint retains both completed build job identities and their terminal
durable-log receipts. Metadata, normal, readonly and timer guest qualification pass against this exact
image, alongside twelve source-bound static-image campaigns. Remaining campaigns
are independent: in-flight work receives no execution or control credit.

## Completed normal, readonly and static regression campaigns

The normal campaign passes **12 actual PC/Q35 boots, 308 syscall captures
and 308 completed returns**, with two native layout refusals. Its 2,476-artifact
manifest is reread; report SHA-256:
`1144b30ee17dd4c4e6eea4bc9aa716434b880076349a45af08089e745a138a7c`.
The separate readonly-media campaign also passes **12 boots, 308 captures
and 308 completed returns**, with two native layout refusals. It rereads 562
inputs, nine tools and all 2,476 artifacts; report SHA-256:
`31ac814c7c654646cd6f65a0ce79c234ddb8dc7cff763d8a15b1dc85999224d4`.
Its completed durable process and independent report reader both exit zero.
With metadata below and the completed timer campaign, these four campaigns have
32 completed boots, 1,112 captures and 1,110 returns; the difference is exactly
two terminal calls.

Seven static campaigns pass **446 refusal controls**: import preparation 18,
boot stack 48, callback finish 62, exit publication 53, callback observation 44,
syscall start 164 and syscall-exit stack 57. Every report binds runtime SHA-256
`9b21d35a1cf14aac2627ff2e9d9f22ff4b748a3403ab1378e0c9450975935686`.
Their processes exit zero with complete, durable, untruncated logs. Static
controls add no native executions or guest boots.

Five more source-bound runtime-safety campaigns pass **575 refusal controls**:
callback-finish stack 19, fault stack 40, loader-alias/start binding 186,
timer activation 308 and callback-dispatch image binding 22. The group job
`1a2985a4cc4-d253-3486` and independent reader `1a298749e7e-d253-3592`
both exit zero with complete durable logs. The reader streams and rehashes
the exact referenced runtime report for each campaign instead of trusting
copied digest labels. Together the twelve static campaigns pass 1,021 controls.
The completed timer guest job `1a2987563e2-d253-359b` passes four real PC/Q35
boots, 308 syscall captures and 308 completed returns. It observes 710 actual
CPL3 interrupts and 35 additional idle interrupts. Its independent reader
`1a2988050dd-d253-363c` rehashes the retained report and its referenced runtime,
image and artifact-manifest bytes. The primary campaign reports its own full
572-input, nine-tool, four-result and 1,347-artifact rereads; the separate reader
does not independently reread all those members. Both processes finish with exit zero and complete,
durable, untruncated logs. Report SHA-256:
`d409b2131c80459e49bba2269c1a9a0d3bf74373f958dc4b8031afa5a937738c`;
manifest SHA-256:
`991feef555697f6c0a33f98319c7a3e4385369e28b3214526ab131edb4ac599f`.
The initial reader assumed an optional manifest `bytes` field and failed before
awarding credit. Its replacement always verifies SHA-256, independently measures
file sizes and also checks a declared size when present; the failed attempt is
retained separately. Remaining activation and memory static campaigns stay open.
These b835471 results do not qualify the later root-path source.

## Completed loader-refusal qualification

Loader-refusal job `1a2988044b6-d253-363b` and independent retained-identity reader
`1a29894dfa7-d253-3746` both exit zero with complete, durable, untruncated logs.
The campaign adds **four real guest boots and six native retirement calls**
(four preserving refusals and two successes), with **zero guest syscalls**. It
keeps all 101 native objects unchanged and compares 81,920 initialized code/data
bytes. Test-only caller variants do not establish standard caller binding or
general loader compatibility. No live CPU control state or guest memory is
modified by the test harness.

The report SHA-256 is
`d2a7795e415b7a73e00ef85a5fc26da72ec34b52ab7f78357bedd9dc89875a53`.
The primary campaign reports complete input and artifact rereads; the separate
reader rehashes the report, runtime-report and manifest bytes, not every original
source or artifact member. Exact identities and process receipts are in
[loader-refusal-execution.json](loader-refusal-execution.json).

Five completed b835471 guest campaigns now total **36 boots, 1,112 captures and
1,110 completed returns**. The six native retirement calls remain separately
counted and do not increase the guest syscall totals. None of this evidence is
transferred to eb007516's root-path image or the standalone getcwd owner.

## Completed metadata guest qualification

The frozen b835471 image passes four real PC/Q35 metadata boots: **188 syscall
captures, 186 completed returns, 106 newfstatat calls and 132 metadata calls**.
There are two terminal calls with no return, not two unexplained missing returns.
All four fixed-cwd publications match the independent immutable-root record.
The campaign compares 88 complete stat records (12,672 bytes) and 29,760
return-register bytes; newfstatat itself has 62 successes and 44 expected refusals.

The final report rereads 569 source inputs, nine tools and all four results. Its
1,220-file manifest is independently reread. The completed process has exit 0,
complete durable logs and no truncation. The report SHA-256 is
`31d39af845c21817591ce8a7d199afc740611a04b940ebf5eee1b64ea64c7b7b`.
These receipts qualify the fixed empty-cwd source, not any later all-slash-root
change or the unfinished broader regression campaigns.

The previous frozen `1a5da05` runtime's actual native and guest evidence remains
separate. It does not qualify these new component bytes. Source hashes, test
receipts, the isolated-author launch failure and its corrected explicit import
bootstrap are retained in [checkpoint.json](checkpoint.json).

`fixed_resident_cwd_runtime_qualified=true`, `runtime_qualified=false`, and
`full_linux_acceptance=HOLD`. General directory descriptors, `chdir`, mounts,
symlinks, arbitrary user-copy transport and full Linux compatibility remain
outside this increment.
