# Native newfstatat for resident regular files

The ordinary HIA component
[`src/x86_vfs_newfstatat.hepta`](../src/x86_vfs_newfstatat.hepta) implements a
bounded x86-64 **newfstatat(262)** contract for the two resident regular files.
It supports named lookup and `AT_EMPTY_PATH` metadata through an existing
regular-file descriptor, without opening, closing or changing any descriptor.
The historical 2026-12-12 native build and ordinary-array host campaign **PASS**:
**10,640 actual native calls, 5,722 publications and 4,918 preserving refusals**.

Those results bind the earlier single-leading-slash source
`29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e`.
They do not qualify the leading-slash candidate
`71cfc7941148670484f485d0b7373caf8d4b4065` or the revised runtime test plan.
The historical standalone checkpoint did not attach syscall 262 to the
default runtime. The separate
[2026-12-21 checkpoint](../validation/native-vfs-newfstatat-leading-slashes-20261221/README.md)
records **10,864 actual native component calls: 5,868 publications and 4,996
preserving refusals** for the leading-slash source. Its complete root and
canary comparisons are independent of the planned guest campaign. That
checkpoint tracks fresh frame/runtime execution separately; historical guest
counts cannot qualify changed source. Full Linux acceptance remains **HOLD**.

The [ABI](../compatibility/native-vfs-newfstatat-abi.json) records the exact
policy, primary Linux references, source lineage and limits. The
[historical qualification receipt](../validation/native-vfs-newfstatat-20261212.json)
indexes the earlier evidence. Metadata and pathname helpers derive from the qualified
[fstat](native-vfs-fstat.md) and [pathname-stat](native-vfs-path-stat.md) owners.

## Leading-slash candidate and runtime test plan

The candidate collapses a nonempty sequence of leading `/` bytes to the same
root starting point. All slash bytes still count toward the unchanged
64-byte pathname capture limit. The resolver reads only the successfully
captured name, checks remaining length before each additional read and
decreases that length on every loop back-edge. Empty-path, slash-only,
relative-dirfd, internal-separator and two-file namespace constraints remain
as specified below.

The revised [focused runtime plan](native-disk-init-newfstatat.md) corrects
`new-double-leading` to success and adds seven requests across the two
lifetimes: three leading slashes, 32 leading slashes with ignored dirfd,
the original capture limit and invalid-flags precedence. Both variants use
47 plan rows and the existing guest observation protocol. Fixed status and
file-size assertions are authored before execution; native outputs never
provide expected values. The plan and its pure model checks add no native
or guest execution evidence. Historical receipts below remain attached to
their original source, objects and inputs.

## Ordinary boundary

```text
native_vfs_newfstatat(q:readbuf, user:mutbuf, state:readbuf) -> u64
effects(read, write, trap)
```

| Root | Exact bytes | Meaning |
| --- | ---: | --- |
| `q` | 224 | Immutable saved register bytes 128, then namespace bytes 96 |
| `user` | 4096 | Caller-owned representation of `[0x600000,0x601000)` |
| `state` | 9024 | Immutable canonical state 8992, then execution pin 32 |

These are accessible, nonaliasing roots held stable for the entire ordinary
call. Pathname and output can overlap inside `user`. The three views expand to
six scalar pointer/length words under the unchanged ordinary views ABI.

| Saved offset | Register | Interpretation |
| --- | --- | --- |
| 0 | RAX | Low 32 bits must select syscall 262 |
| 24 | RDI | Signed low 32-bit `dirfd` |
| 32 | RSI | Full 64-bit pathname address |
| 40 | RDX | Full 64-bit output address |
| 64 | R10 | Low 32-bit flags |

Other registers are ignored. In particular, upper halves of RDI and R10 do
not change their low 32-bit arguments, while pathname/output addresses are
never truncated. Results retain all 64 bits: zero or a two's-complement errno.
Other syscall numbers return `ENOSYS` through this export.

## Exact admission and error order

Every selected request first follows the same sequence:

1. Require the exact root lengths, otherwise `EINVAL`.
2. Require low32 syscall 262, otherwise `ENOSYS`.
3. Attempt bounded pathname capture, retaining a possible capture error.
   With `AT_EMPTY_PATH`, NULL or a first NUL becomes the empty sentinel.
4. Validate the complete canonical graph. Its `EIO` precedes every remaining
   result, including retained capture errors and invalid flags.

The canonical graph guard is this component's internal-buffer protocol. Linux
does not expose an equivalent caller-supplied canonical graph.

### Empty path through a nonnegative FD

A captured empty name and a nonnegative signed-low32 dirfd select the FD fast
path. This branch **skips the namespace and every flags-mask check**. Unknown
flag bits are therefore ignored on this branch, as in the pinned Linux path.

The requested FD must be covered, occupied and represent a resident regular
file. Missing or out-of-range FDs return `EBADF`. After selecting the inode,
the component checks the execution pin, the absence of an active executable
writer, and the complete output interval, then publishes metadata. Bad-FD
errors precede pin and output errors. The namespace can contain arbitrary
bytes because this branch never reads it.

### Normal path

Every other case checks the following, in order:

1. Normal low32 flags mask `0x7900`; unknown bits return `EINVAL`.
2. The retained pathname capture error, if any.
3. Both complete namespace rows, including padding and name uniqueness.
4. Empty-negative-dirfd handling, or nonempty dirfd/path-form handling.
5. Bounded component syntax and inode lookup.
6. Execution pin and the active-executable-writer invariant.
7. The complete 144-byte output interval.
8. Current inode size and exact metadata publication.

Consequently, normal invalid flags can win over an already attempted pathname
capture error. A valid captured name that fails lookup returns its lookup
error before output-address validation. Canonical and namespace `EIO` guards
retain their explicitly declared positions.

## Flags and pathname scope

| Normal flag | Value | Effect in this resident regular-file component |
| --- | ---: | --- |
| `AT_SYMLINK_NOFOLLOW` | `0x0100` | Accepted; there are no symbolic links |
| `AT_NO_AUTOMOUNT` | `0x0800` | Accepted; there are no automounts |
| `AT_EMPTY_PATH` | `0x1000` | Enables NULL/empty-name handling |
| `AT_STATX_FORCE_SYNC` | `0x2000` | Accepted; no remote synchronization is represented |
| `AT_STATX_DONT_SYNC` | `0x4000` | Accepted; no remote synchronization is represented |

All **32 combinations** of these five bits are admitted on the normal path,
including both sync bits together (`0x6000`). The pinned source's combined-sync
rejection belongs to the separate statx path. This component does not claim
remote-filesystem, timestamp-refresh or statx behavior. The empty/nonnegative-FD
branch bypasses the normal mask entirely.

The dynamic namespace has two 48-byte rows beginning at q offset 128. Each
contains inode identity 1 or 2, a u64 length 1..31, and 32 name bytes. Named
bytes must be nonzero and non-slash; remaining padding must be zero. Both
names must be unique. Names can alias one inode or swap inode selections.
There is no hardcoded `alpha`/`beta` lookup.

The retained scanner examines at most 64 bytes. Successful nonempty captures
have 1..63 bytes, including every leading slash. Sixty-four nonzero
bytes return `ENAMETOOLONG`; reaching the page end sooner returns `EFAULT`.
The scan limit is checked before the next boundary check: starting at offset
4032 with 64 nonzero bytes gives `ENAMETOOLONG`, while offset 4033 with 63
nonzero bytes gives `EFAULT`. A NUL at the last accessible byte is consumed.

Without `AT_EMPTY_PATH`, an empty string produces `ENOENT` and NULL produces
`EFAULT`, subject to the preceding graph and flags checks. The flag does not
turn a non-NULL inaccessible address into an empty name.

After the preceding admission steps, dirfd/path-form results are:

| Form | Result |
| --- | --- |
| Nonempty absolute name | Ignore dirfd, then apply bounded syntax and lookup |
| Nonempty relative name, `AT_FDCWD` | Apply bounded syntax and lookup |
| Nonempty relative name, invalid/missing FD | `EBADF` |
| Nonempty relative name, live regular-file FD | `ENOTDIR`, before bounded syntax |
| Empty with `AT_EMPTY_PATH`, nonnegative FD | FD fast path described above |
| Empty with `AT_EMPTY_PATH`, `AT_FDCWD` | `EOPNOTSUPP` after normal flags/namespace checks |
| Empty with `AT_EMPTY_PATH`, other negative dirfd | `EBADF` after normal flags/namespace checks |

The leading-slash candidate accepts repeated leading slashes. Slash-only
paths, internal or trailing separators, `.` and `..` remain `EOPNOTSUPP`.
Removing the leading slashes does not turn a slash-only path into the
`AT_EMPTY_PATH` descriptor shortcut. For a relative form, invalid/regular-FD
errors precede those syntax refusals; absolute forms ignore dirfd first.
An empty `AT_FDCWD` directory query is explicitly unsupported. There is no
directory traversal, symlink, mount or general Linux pathname implementation.

## Publication and preservation

Every component refusal preserves the complete request, user array and state.
Success preserves q and state, changing only the admitted 144-byte output.
No FD/OFD reference, generation, access flag, cursor, inode content or execution
pin is changed. Named lookup requires no free descriptor or generation.

Output may overlap the pathname because all pathname, admission and metadata
reads finish before publication. The last admitted output start is
`0x600f70`. The full interval must lie in the represented user window; there
is no partial output or modeled machine-fault rollback.

| Offset | Bytes | Field | Resident value |
| --- | ---: | --- | --- |
| 0 | 8 | `st_dev` | 1 |
| 8 | 8 | `st_ino` | Selected canonical inode 1 or 2 |
| 16 | 8 | `st_nlink` | Fixed 1 |
| 24 | 4 | `st_mode` | `0100600` |
| 28, 32 | 4 each | `st_uid`, `st_gid` | 0 |
| 36 | 4 | Padding | 0 |
| 40 | 8 | `st_rdev` | 0 |
| 48 | 8 | `st_size` | Current canonical size, 0..4096 |
| 56 | 8 | `st_blksize` | 4096 |
| 64 | 8 | `st_blocks` | Fixed 8 units of 512 bytes |
| 72..119 | 48 | Timestamp pairs | 0 |
| 120..143 | 24 | Reserved words | 0 |

This is the qualified resident-copy metadata policy. It does not preserve
original disk metadata. Fixed block accounting reflects the full resident
allocation, including when logical size is zero; fixed nlink does not count
dynamic namespace aliases.

## Pinned Linux source and retained HIA

The primary reference is Linux **7.3.4**, commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, also recorded in
[`linux-source-lock.json`](../compatibility/linux-source-lock.json). The
[pinned Makefile](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Makefile)
identifies version 7.3.4.

| Primary source | Checked relationship | Git blob SHA |
| --- | --- | --- |
| [fs/stat.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/stat.c) | `vfs_fstatat` obtains the filename, takes the nonnegative empty-FD shortcut, otherwise enters `vfs_statx`; output packing follows successful metadata lookup | `e03954c36b33e1b8c73087b383f4fbc76ae011a1` |
| [include/linux/fs.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/fs.h) | `getname_maybe_null` distinguishes `AT_EMPTY_PATH` and NULL | `f155984f5bd04fb822033fd5003ab0d306e0cf1f` |
| [fs/namei.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/namei.c) | Empty first byte, retained filename errors, NULL-name conversion, absolute paths before dirfd, relative `EBADF`/`ENOTDIR` | `e45e30603215d3c65cc8c7509d56c02bdc5c27b0` |
| [include/uapi/linux/fcntl.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/fcntl.h) | Numeric `AT_*` values | `e43e3de3e9ee44a209448ebe1f907394a7c07ad6` |
| [include/linux/syscalls.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/syscalls.h) | Casts to declared syscall argument types | `8413b624ad4782b5456d0eb7f6743377df078fcc` |
| [x86 syscall wrapper](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/syscall_wrapper.h) | RDI, RSI, RDX, R10 register ordering and declared casts | `7e88705e907f411b416d25e533e06623997555ea` |

In `fs/stat.c`, the normal mask is checked before `filename_lookup` consumes a
captured error. The combined-sync rejection appears in `do_statx`, not the
newfstatat call chain; `vfs_getattr_nosec` masks query flags before the filesystem
callback. This establishes the selected source-order policy, not a universal
filesystem behavior claim. No raw Linux reference syscall was executed.

The historical [author](../tools/author_x86_vfs_newfstatat.py) retained all **23 complete
private helper functions** from the published pathname-stat source. Function
and call names become private `nfat_` names. The explicit pathname reader
changes one actual-register offset from 24 to 32; its other selector retains
implicit `AT_FDCWD` after the new entry has admitted the real dirfd. Inverse
adaptation restores every original complete helper body.

That historical chain preserves the fstat canonical readers, pin/writer predicates and
stat emitter, plus the pathname scanner, namespace checks and resolver. The
three new functions own the new syscall sequence, EMPTY_PATH capture and FD
selection. That recorded source has **50,522 bytes, 26 functions, 138 blocks and 701
operation or terminator lines**, within the unchanged compiler limits.

The leading-slash candidate instead records 22 retained helpers and one
explicitly modified newfstatat-private resolver. Its deterministic author
updates the source, ABI and lineage together while retaining 26 functions.
The original pathname-stat author, source and helpers are unchanged.

| Retained pathname-stat input | SHA-256 |
| --- | --- |
| HIA source | `50f20db8d2b603d8c49c237c76117e7edac6d97dff703c7460f021639a26ccf0` |
| ABI | `e6dcff804764515d1cd2be3ed938326edaee2686153b4d871200164766352c05` |
| Author | `8f2eadd598d30c852eca1cdf4736383173aca8ab644dbde3679e7c1b1a212a76` |

The [new build helper](../tests/vfs_newfstatat_support.py) verifies this full
recomposition and the preceding fstat/open bindings. Seven complete builder
and verifier functions are retained from the pathname-stat helper with only
component/report/artifact label substitutions; gate and readback checks remain
unchanged. No compiler profile, toolchain lock or previous component is edited.

## Historical native build: 2026-12-12 source

The first authoring attempt, `newfstatat-native-r1`, was rejected by the existing
compiler before emitting an ELF. The newly authored blocks reused SSA value
names. Giving those new values unique function-local names produced r2; the
retained helper bodies and compiler remained unchanged. The r1 report is kept
as an unsuccessful build, with zero component entries.

The final r2 build is **COMPILED**:

```text
/dev/shm/heptakernel-f6856c2d6dc6/newfstatat-native-r2/report.json
SHA256 4f88c9ca93c7bcb1bc28df3a50d8a550d1c701ccdaa64df988104890b3730e34
```

It binds **52 inputs**. Two real native compiles with an empty PATH produce
identical complete objects. The unchanged ordinary gate admits **one object,
one contract-1 ABI record and zero rel32 relocations**, capacity **24**, code
**0**. The record has view types `[6,7,6]`, effect mask 14, u64 result and six
register words. Complete object, linked and loaded native text are bound.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 50,522 | `29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e` |
| ABI | 23,436 | `e2834840a7e845bfd0e0d07808ac8df914a6891debb123923e8e64042d8aad94` |
| Native object | 37,120 | `bd972b570a6f49c0d16d76c271fa0a33cc1057f416d82b8ac088bc730c1a3a12` |
| Native `.text` | 36,021 | `a19502e7ff9f407eea94169c88b4d7ac6a02f2429703b6f7793ecee0c7e07903` |

This build itself invokes zero newfstatat entries. The following host campaign
executes that exact complete native object.

## Historical independent host campaign: PASS

[`tests/test_x86_vfs_newfstatat.py`](../tests/test_x86_vfs_newfstatat.py) freezes
its independent register, path, dirfd, flags and error-order oracle before
native execution. Existing pure graph, pin, metadata-packing and file-history
models are reused with explicit attribution. Expected results are not derived
from native outputs. The test source SHA-256 is
`93bcc78bf639634df974cfcab967278a5d09c95c98371f9e5cf7c42290d9a545`.

The first actual campaign against r2 passed without a model adjustment,
production repair or repeated native campaign:

```text
/dev/shm/heptakernel-f6856c2d6dc6/newfstatat-host-r1/report.json
SHA256 551dbd8973f3f4bf44013f7d90c9911ca8aee25213e18706417cbd143e465054
```

| Actual observation | Count |
| --- | ---: |
| Native component calls | 10,640 |
| Successful metadata publications | 5,722 |
| Publications through the empty-FD branch | 4,536 |
| Publications through named lookup | 1,186 |
| Refusals preserving all complete roots | 4,918 |
| Complete request/user/state bytes compared | 141,953,250 |
| Surrounding canary bytes compared separately | 2,042,880 |
| Published stat-structure bytes compared | 823,968 |
| Frozen host inputs reread | 88 |
| Actual guest syscalls / guest boots / privileged executions | 0 / 0 / 0 |

The **823,968 stat bytes are a subset** of the complete user-root comparisons,
not an additional total. Both q and the complete state are retained on every
call. Every refusal retains all user bytes; every success retains the bytes
outside the 144-byte publication. Surrounding canaries remain unchanged.

The campaign covers all 32 normal flag combinations and the empty-FD flag
bypass. Its 8,192 occupancy cases exercise all 256 masks, shared and independent
OFD models, every FD slot and both empty-path representations. Other groups
include 168 dirfd/path-form ordering cases, 512 pathname queries independent
of FD capacity, 23 pathname/output overlaps, and 1,024 metadata queries over
states derived from pure file histories. Those histories create fixtures;
they are not additional native open/write/close executions.

Full-width pointers, signed-low32 dirfds, ignored high register halves,
namespace aliases and invalid padding, exact root shapes, capture boundaries,
pin/writer state, output ends, and generation exhaustion are also covered.

| Full-width result | Actual calls |
| --- | ---: |
| 0 | 5,722 |
| `EBADF` (-9) | 4,491 |
| `EINVAL` (-22) | 125 |
| `EIO` (-5) | 92 |
| `EOPNOTSUPP` (-95) | 69 |
| `EFAULT` (-14) | 53 |
| `ENOENT` (-2) | 43 |
| `ENOTDIR` (-20) | 32 |
| `ENOSYS` (-38) | 10 |
| `ENAMETOOLONG` (-36) | 3 |

### Compact evidence retains complete observed roots

The harness compares every actual returned root byte with the independently
predicted root. It stores complete before/after root byte strings in
`roots.jsonl.gz`, addressed by SHA-256, and each call record refers to those
strings. Repeated roots are stored once; an existing digest is reused only
after byte equality is checked. The stored bytes are actual observations,
not substitutes reconstructed from expected values.

There are **1,659 distinct root blobs**, containing **7,103,202 uncompressed
root bytes**. This deduplication reduces storage without changing the
141,953,250-byte comparison total. The call records also preserve the full
native return, expected phase, fixture identity and before/after canaries.

| Evidence | Compressed bytes | SHA-256 |
| --- | ---: | --- |
| `calls.jsonl.gz` | 367,651 | `86fc9826ceba4ab76a5f2bfdcff510f0ebbfe6b1c70b90b039f6eb29ace752a1` |
| `roots.jsonl.gz` | 190,418 | `62fcff5a9c1db4fb9b38c16c3ebfcca53953929672031fd67a9a187641c5ae87` |

The pure preflight evaluates all 10,640 fixtures before native execution.
The saved-trace replay then verifies all 10,640 records, blob hashes, complete
roots, fixture bytes and canaries with the **same host oracle**. Both add zero
native calls; their records are not added to the actual campaign total.
That replay is not a second independent oracle or a separate source/security
audit. All 88 source inputs, tools and native objects are reread, and the
complete loaded native text remains equal to the compiled object.

A separate saved-record consistency review recounts all 10,640 records and
63,840 before/after references to the 1,659 complete root blobs. It confirms
complete request/state preservation, all 4,918 refusing user roots, saved
canary equality, and no successful changes outside the declared output.
The 823,968 output-extent bytes contain 823,918 bytes whose values actually
change; an unchanged byte inside a successful structure remains part of the
complete 144-byte comparison. The review hashes the saved artifacts and
source identities as opaque bytes. It reruns no semantic model, interprets
no implementation source, and adds no native or guest execution. Its precise
scope and identity are included in the qualification receipt.

## Reproduce and interpret

`make test-native-vfs-newfstatat` builds and qualifies this standalone ordinary
component. It takes `HEPTA_COMPILER`, `HEPTA_LINK_VIEWS_COMPILER_DIR` and
`VFS_NEWFSTATAT_TEST_OUTPUT` (default `build/vfs-newfstatat-host`), with no
default-runtime or guest dependency. The CI artifact path is provided for
future CI executions; no remote CI success is claimed by this local receipt.

Use fresh output directories after qualifying the existing core and views
compilers:

```sh
python3 -B tools/author_x86_vfs_newfstatat.py --check
python3 -B tests/vfs_newfstatat_support.py \
  --core-compiler .toolchain/compiler/native-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --output /tmp/heptakernel-newfstatat-native-fresh
python3 -B tests/test_x86_vfs_newfstatat.py \
  --build-report /tmp/heptakernel-newfstatat-native-fresh/report.json \
  --output /tmp/heptakernel-newfstatat-host-fresh
```

The helper exposes `build(output,args)`, `verify(built)`, `binding()`,
`source_paths()`, `identity()`, `sha()` and `EXPORT`. Its object is
`built['objects']['newfstatat']`. Build arguments are `core_compiler` and
`views_compiler_dir`. Pure-model preflight is kept separate from native counts.

The historical evidence is finite ordinary-array qualification. It includes no protected
page experiment, signal-fault transport, raw Linux reference syscall, kernel
entry, physical-memory access or guest execution. General pathname resolution,
directory metadata, symlinks, mounted-filesystem metadata, faultable user copies,
concurrency and complete Linux syscall behavior remain open. A future runtime
attachment or changed owner requires its own exact source/image binding and
host/guest evidence. The revised runtime test plan does not supply that evidence.
