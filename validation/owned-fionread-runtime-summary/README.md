# Owned-page FIONREAD: completed bounded qualification

The owned-page `ioctl(FIONREAD)` caller passed fresh native execution and guest
qualification on one exact 78-object image: **3,317 native caller cases and 56
PC/Q35 boots with 1,692 completed syscall returns**. The focused FIONREAD tests
account for 279 native cases and eight guest boots. The other cases are retained
caller and runtime regressions rerun against the changed caller and image.

This is a bounded regular-file output-transport result. The full Linux
replacement gate remains **HOLD**. The compiler/build report remains `BUILT`
with `runtime_qualified: false`; the separately identified finite test suites
provide the execution evidence. No global compatibility flag was promoted.

[summary.json](summary.json) carries complete report, archive, and index SHA256
values, entrypoint names, image identity, object comparison, proof arithmetic,
and limitations. This directory contains the compact result summary. Complete
raw observations, native artifacts, source snapshots, and original test reports
are preserved in a local indexed capsule and are not included in this directory.

## Exact candidate and preserved implementation

The tested functional source was recovered from the previously frozen `r4`
source checkpoint based on `cf28850bb6a4e2b7e4ceb7cb4fc87f34668d6f94`, then built
and executed afresh. The candidate image is 2,379,600 bytes with SHA256
`e3fc6967793fc5791961561b08f799438fdd08e1a6930166a53d650b0b72966c`.
Its build report SHA256 is
`555f85b6986d1793158977a1713e1359a4d8f432c623938a970202c2b2558f7e`.
There are 355 frozen build inputs and 78 unique native objects.

All 78 predecessor/candidate complete objects were read and compared. **77
objects, totaling 2,167,480 bytes, are byte-identical**. Only the native usercopy
frame caller changes: 108,096 bytes becomes 117,048 bytes. The unchanged
FIONREAD provider is shared with the existing VFS graph; no replacement provider
or object-count inflation supplies the result. The usercopy ordinary graph has
20 objects and shares nine complete provider objects. The caller has 18 imports
and 34 external call sites. The seven ordinary graph sizes are
`[32, 8, 4, 2, 1, 20, 2]`.

The exact-image static boot-stack proof passes: maximum call-path requirement
20,032 bytes, reservation requirement 64,192 bytes, configured stack 65,536
bytes. The 45,504-byte difference between the configured stack and maximum
call path is not an observed runtime stack high-water measurement.

## Executed suites

Each row records a completed PASS. Report identifiers below are SHA256 prefixes;
the JSON summary contains their full values. Native call counts and guest
syscall-return counts describe different execution modes and are not added
together as a single test count.

| Suite | Execution | Native calls | Boots | Guest returns | Original report SHA256 |
| --- | --- | ---: | ---: | ---: | --- |
| fionread-guest-r1 | PC/Q35 guest | — | 8 | 212 | `c72d69bfc867…` |
| fionread-native-r1 | native caller | 279 | — | — | `3670b43c9222…` |
| retained-caller-r1 | native caller | 582 | — | — | `d64e4e7569c6…` |
| retained-fstat-guest-r1 | PC/Q35 guest | — | 4 | 140 | `1f3a7475239e…` |
| retained-iovec-caller-r1 | native caller | 325 | — | — | `a5df05bbef8b…` |
| retained-iovec-guest-r1 | PC/Q35 guest | — | 8 | 224 | `8f1cb174ca0d…` |
| retained-open-caller-r1 | native caller | 270 | — | — | `cfd5841f5e71…` |
| retained-open-guest-r1 | PC/Q35 guest | — | 4 | 112 | `c4a92e24304d…` |
| retained-path-caller-r1 | native caller | 102 | — | — | `1d5535360a3e…` |
| retained-path-guest-r1 | PC/Q35 guest | — | 4 | 122 | `55386eb99d48…` |
| retained-pio-guest-r1 | PC/Q35 guest | — | 4 | 150 | `902ba9f1069f…` |
| retained-piov-caller-r1 | native caller | 387 | — | — | `ecb95bf01bdf…` |
| retained-piov-guest-r1 | PC/Q35 guest | — | 8 | 224 | `308535d090d1…` |
| retained-piov2-caller-r1 | native caller | 1372 | — | — | `a1061997e073…` |
| retained-piov2-guest-r1 | PC/Q35 guest | — | 8 | 246 | `c7e1261dc887…` |
| retained-stat-guest-r1 | PC/Q35 guest | — | 4 | 146 | `5657924ca840…` |
| retained-usercopy-guest-r1 | PC/Q35 guest | — | 4 | 116 | `ec15003b3b6d…` |
| **Total** | | **3,317** | **56** | **1,692** | |

Each guest suite used the exact image above. PC and Q35 run the same selected
workload variants, with independent disk inputs and observations for each boot.
Workload preparation, compiler verification, retained Linux reference controls,
and observation replays are not counted as new guest boots.

## What the focused cases establish

The native focused entrypoint links the actual HIA caller and the complete
unchanged native FIONREAD owner. Its planner and physical-transfer callbacks are
bounded ordinary-array doubles, so its 279 cases establish caller behavior,
owner interaction, root preservation, error ordering, integer boundaries, and
admission/transfer decisions without executing privileged instructions. It
enters the real provider 259 times and compares 35,488,800 complete root bytes.

The actual guest campaign runs four workload variants on each of PC and Q35.
Its 212 completed syscall returns include 114 ioctl calls: 106 owned-page calls
and eight legacy-window calls. There are 60 EFAULT returns, 30 partial-plan
refusals, 12 zero-prefix plans, 14 owner refusals, and eight successful outputs
across two noncontiguous physical pages. The complete successful owned outputs
copy 152 bytes. All 30 partial-plan controls use sentinel prefixes that differ
from the bytes a forbidden partial copy would publish.

The implementation stages the four-byte result through the existing owner,
restores the full-width request fields, requires admission of all four bytes,
and only then invokes the physical-copy terminal. These observations cover
unchanged output on mapping/permission refusal, endpoint bounds, error ordering,
low32 syscall/fd/command aliases, full-width pointer preservation, and unchanged
canonical descriptor/OFD/inode state. The guest observer reads memory and
register records; it neither writes expected output into the guest nor replaces
the native provider.

A separate reviewer re-read the complete native binding and all 279 focused
host traces. The reviewer also replayed the frozen observer against all eight
focused raw guest dump/log sets and matched the original 212 returns, including
60 EFAULT results. This is a separate replay using the same observer, not eight
additional boots or a second independently implemented full oracle.

## Preservation and reproducibility

The local capsule preserves 21,753 original member instances totaling
1,415,136,628 bytes before compression. These totals include repeated source
snapshots carried by separate original suites; they are not unique-file counts.
Every archived member and its original were hashed and re-read before completed
expanded suite outputs were retired. The native runtime and frozen functional
source remain separately available for review.

A standalone local verifier streamed every indexed archive member, checked
20,391 local report identity records, reconciled all native trace rows and guest
report counts, and returned PASS. It performs zero native executions, guest
boots, or raw-observer replays. The per-suite archive and index hashes in the
summary bind the complete preserved originals; the public summary alone does
not reproduce those raw artifacts. The Make targets and test entrypoints remain
the path to producing fresh observations with the required native toolchains,
QEMU, and filesystem tools.

## Remaining boundaries

The selected unknown ioctl commands still expose the retained provider's `-95`
result. The [pinned Linux reference](../owned-fionread-linux-reference/README.md)
returns `-25` for those controls. Correcting that outer ABI boundary is a
separate pending increment; this result does not establish general ioctl
compatibility.

Owned transport relies on stable, exclusively owned, resident mappings on a
single BSP and the existing bounded initial/anonymous windows. This work does
not add general supervisor page-fault recovery or SMP synchronization. The
complete kernel rewrite and Linux acceptance gates remain open.
