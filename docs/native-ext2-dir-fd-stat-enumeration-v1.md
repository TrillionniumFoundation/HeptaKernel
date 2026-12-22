# Typed ext2 directory fstat with retained enumeration

The ordinary six-object composition connects the versioned directory fstat
owner to retained directory enumeration. An admitted directory descriptor can
be enumerated, duplicated, inspected with fstat, closed and reused while the
same native owner allocation retains its descriptor references and cursors.

The implementation is [directory fstat owner v1](native-ext2-dir-fd-stat-owner-v1.md)
plus the [stack-separated enumeration source](../src/ext2_dir_fd_stat_enumeration_stack_v1.hepta).
The [enumeration ABI](../compatibility/native-ext2-dir-fd-stat-enumeration-stack-v1-abi.json)
and [reproducible author](../tools/author_ext2_dir_fd_stat_enumeration_stack_v1.py)
define the source transformation and active provider identity.

## Buffers and call order

The host composition retains four disjoint allocations throughout each flow:

| Buffer | Size | Purpose |
| --- | ---: | --- |
| Image | Complete immutable image extent | Original admitted ext2 bytes |
| Owner | 1,336,192 bytes | Canonical descriptors, open-file descriptions, staged directory data and enumeration protocol |
| System | 122,880 bytes | Enumeration output and complete authority backup |
| Stat output | 4,096 bytes | Separate destination whose first 144 bytes hold x86-64 stat |

The three descriptor exports keep the original image/readbuf, owner/mutbuf,
stat-output/mutbuf signature. The two enumeration exports take image/readbuf,
owner/mutbuf, system/mutbuf. All five public signatures use parameter codes
[6,7,7]. The six linked objects expose nine exports in total because the
coordinator, linearizer, snapshot and emitter remain independently bound.

The exclusive caller may perform descriptor lifecycle operations and fstat in
FRESH or DONE phases. A successful probe enters READY after restoring the
complete provisional owner authority. During READY the caller writes only
completed_bytes and copy_fault, then calls replay. Replay validates the
original request and authority, invokes the original provider, restores the
raw count, checks its actual return and cursor, and commits DONE or the
existing fatal path. These are caller sequencing preconditions. The fstat
owner does not implement a new READY-phase lock.

Each successful fstat writes exactly 144 bytes and preserves the output
suffix, complete owner, image and system allocations. Refusals preserve all
four allocations. This lets metadata inspection observe a retained directory
without advancing its cursor or changing shared descriptor ownership.

## Stack correction

The first six-object build used the original enumeration function bodies:
probe required 72,784 bytes and replay 73,552 bytes. Both failed the original
65,536-byte standalone policy. Splitting preparation and completion around the
provider reduced probe to 65,248 bytes. Replay still required 65,776 bytes.

Revision 3 moves three fixed eight-byte reads into small read-only helpers,
retaining their values before the provider. The unchanged preparation checks
bound completed bytes to [0,4096]; the unchanged observation helper returns
only zero or unsigned -5. On that exact domain, observed <= completed is
equivalent to observed == 0 and removes one further caller temporary.

The author reconstructs both original exported bodies exactly, preserves all
19 original other functions and checks all private calls fit the existing
six-word convention. Source controls include all 8,194 permitted pairs of
observation status and completed count. The compiler and stack analyzer are
unchanged.

The fresh complete graph passes all nine export analyses. Probe requires
65,248 bytes; replay requires exactly 65,536 bytes under
3 * (complete body bound + 8) + 4096. There is no remaining capacity under
this standalone policy for the longest replay chain. Every reachable source
change requires a fresh complete stack analysis. The earlier failed graphs
remain separately preserved.

## Native behavior and independent replay

The native campaign executes 509 calls:

| Entry | Actual completed calls |
| --- | ---: |
| Directory init | 11 |
| Directory open | 33 |
| Directory dispatch | 276 |
| Enumeration probe | 98 |
| Enumeration replay | 91 |
| Total | 509 |

Eleven continuous flows account for 401 calls. They retain the same four
allocations, compare actual state before each operation and apply only
declared caller writes. They cover complete and partial enumeration, EOF,
zero-copy fault outcomes, tombstones, shared dup cursors, independent opens,
last close and reuse. The flows include 221 fstat operations and 28 scripted
copy-completion steps. Six directory variants come from three complete
e2fsprogs images.

Another 108 calls cover the original 52 fixture calls and 56 protocol steps,
including 53 refusal cases. These isolated fixture setups are distinguished
from the eleven native init/open histories.

Every call compares full buffers and guards against the independent models.
The actual loader campaign records three attempts, two returned library
loads and one admitted library; the two negative controls never call a
subject entry. The admitted code, export addresses and complete executable
text are checked against the frozen graph.

The independent saved mode rechecks all 509 original observations, both
begin/return journal entries, caller patch bounds and allocation continuity,
without loading the library or making a new subject call. Native and saved
modes each match 319 declared inputs to actual complete project reads and
use two read-only decoder processes. Their compiler, gate, guest and
privileged execution counts are zero; the separate fresh graph recorded
13 HIA compiler processes and one ordinary gate call.

A separate artifact audit runs the unchanged production verifier under a
read-only observer. It binds 314 graph source inputs, 367 build files and
16 direct compiler qualification files. One read-only objdump process
decodes the complete linked text; its exact input and full stdout/stderr
are retained while all nine stack bounds are recomputed. This audit
contributes no compiler, gate or subject execution.

## Evidence and integration

The [source derivation capsule](../validation/ext2-dir-fd-stat-enumeration-stack-v1-20261222/source-r3/README.md)
retains the full source/inverse checks and the earlier stack diagnosis.
The [six-object build capsule](../validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/README.md)
contains all original build outputs, input snapshots, exact qualified
compiler directories and available process streams.

The [native and saved host capsule](../validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/host-r1/README.md)
retains all 509 observations, 1,018 begin/return journal entries and
716 complete compressed buffer files. Full integrity readback decoded
876,666,624 bytes. The [separate saved graph audit](../validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/saved-audit-r1/README.md)
retains the additional decoder's complete records and its exact dependency
on the published graph.

Both the [first failed graph](../validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/failed-graph-r1/README.md)
and [second failed graph](../validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/failed-graph-r2/README.md)
retain their actual failure status and the original fixed budget.

The completed qualification covers exclusive ordinary buffers with a
retained immutable image. Copy completion is scripted in these host flows;
actual user-memory publication and final cross-batch d_off publication
remain separate work. Default descriptor/image lifetime integration,
resident whole-image stack placement, concurrent process ownership and
full Linux directory semantics remain open. Coverage entries retain
IN_PROGRESS.
