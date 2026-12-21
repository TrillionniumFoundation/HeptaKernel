# Native newfstatat for resident files and the fixed root

The ordinary HIA component
[`src/x86_vfs_newfstatat.hepta`](../src/x86_vfs_newfstatat.hepta) implements a
bounded x86-64 **newfstatat(262)** contract for two resident regular files and
their component-defined fixed resident root.
It supports named lookup and `AT_EMPTY_PATH` metadata through an existing
regular-file descriptor. With `AT_FDCWD`, NULL or an empty pathname and
`AT_EMPTY_PATH` select the fixed root. None of these operations opens, closes
or changes a descriptor.
An absolute pathname consisting of 1..63 slash bytes also selects that same
root, ignoring dirfd and without requiring `AT_EMPTY_PATH`.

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

The current all-slash root increment now passes **14,715 actual native
component calls**, with 9,353 publications and 5,362 preserving refusals.
This is ordinary caller-array execution, with **zero guest boots and zero
guest syscall entries**. The separate source-bound
[root-path receipt](../validation/native-vfs-newfstatat-root-path-20261221/README.md)
records complete-root, canary and loaded-text comparisons. Its source SHA-256 is
`a5f25131fc7ae9a755a32025e32e1797729cd999b4ff1680ec087f0fa14c76d4`.
The semantic contract schema is `heptakernel.native-vfs-newfstatat-abi.v2`;
the public machine ABI is unchanged. The historical native receipts below
remain bound to their recorded sources. The complete prior b835 resident-cwd
source, SHA-256
`3da42e312f657d793c0279b5121a57463341e751254ffa139faf2732f604f03d`,
is recovered by the exact root-path inverse. Parent-owned frozen b835 native,
frame and guest campaigns remain separate from this changed-source campaign.

The [ABI](../compatibility/native-vfs-newfstatat-abi.json) records the exact
policy, primary Linux references, source lineage and limits. The
[historical qualification receipt](../validation/native-vfs-newfstatat-20261212.json)
indexes the earlier evidence. Metadata and pathname helpers derive from the qualified
[fstat](native-vfs-fstat.md) and [pathname-stat](native-vfs-path-stat.md) owners.

## Retained leading-slash behavior and runtime test plan

The candidate collapses a nonempty sequence of leading `/` bytes to the same
root starting point. All slash bytes still count toward the unchanged
64-byte pathname capture limit. The resolver reads only the successfully
captured name, checks remaining length before each additional read and
decreases that length on every loop back-edge. An exhausted all-slash
absolute name now returns resident-root inode 3 from the resolver. Empty-path,
relative-dirfd, internal-separator and two-file namespace constraints remain
as specified below. Root selection adds no additional byte read.

The revised [focused runtime plan](native-disk-init-newfstatat.md) corrects
`new-double-leading` to success and adds seven requests across the two
lifetimes: three leading slashes, 32 leading slashes with ignored dirfd,
the original capture limit and invalid-flags precedence. Both variants use
47 plan rows and the existing guest observation protocol. Fixed status and
file-size assertions are authored before execution; native outputs never
provide expected values. The plan and its pure model checks add no native
or guest execution evidence. Historical receipts below remain attached to
their original source, objects and inputs.

The historical resident-cwd increment left that nonempty-path policy unchanged.
The current root-path delta changes only the all-slash exhaustion result.
Frame propagation, usercopy providers and guest expectations are separate
integration owners. Standalone native execution now passes; a fresh integrated
image and guest qualification remain required.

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

## Fixed resident root ownership

The resident filesystem namespace owner defines one root for each admitted
resident namespace instance. The caller supplies a stable snapshot of that
root's two namespace records in q. `AT_FDCWD` is permanently bound to that
root; there is no mutable cwd selector, chdir operation or directory FD.
The root is immutable and clockless. Its metadata is explicitly created by
this component contract, including uid/gid 0, rather than inferred from
caller credentials or copied from a mounted filesystem.

The root shares resident device identity 1 with its two files, and has stat
inode identity **3**. That identity is outside the canonical inode table.
Namespace child IDs remain strictly 1 and 2, and neither an OFD nor an inode
state slot is added. The root has directory mode `040755`, nlink 2 for its
implicit self and parent links, and no subdirectories. Its size 96 describes
two 48-byte resident namespace records; implicit self and parent links are
not extra stored records. Virtual directory metadata allocates no data
blocks, so `st_blocks` is 0. Timestamps, padding and reserved fields are zero.
These values are **component-defined resident metadata, not observed ext2
metadata**.

The component selects this identity only after normal flags, capture and
namespace validation. It retains the existing execution-pin, active-writer
and output guards. A separate metadata dispatch then calls the private
`nfat_cwd_emit` before canonical inode addressing. This distinction matters:
the regular-file formula `768 + (inode - 1) * 4112` gives 8992 for identity 3,
which is the execution-pin start, and its size offset would read the pin
epoch at 9000. The root branch never performs that addressing or uses any
file size, FD occupancy or pin epoch as root metadata.

The private emitter writes all 144 bytes through 18 calls to the retained
`nfat_write_word`. The regular-file `nfat_emit`, canonical readers and namespace
validator remain byte-identical to the pre-cwd component. Relative dot/dotdot,
internal or trailing separators after a regular component, and directory
traversal remain unsupported. All-slash root selection reaches the existing
pin, writer, output and metadata branches; the complete entry and root emitter
are unchanged from b835.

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
4. For an empty name, select the fixed resident root only for `AT_FDCWD`;
   other negative dirfds return `EBADF`. Otherwise apply nonempty
   dirfd/path-form handling.
5. For nonempty absolute names, bounded all-slash exhaustion selects root
   inode 3; otherwise check bounded component syntax and inode lookup.
6. Execution pin and the active-executable-writer invariant.
7. The complete 144-byte output interval.
8. Publish immutable root metadata, or read the selected regular inode size
   and publish its existing metadata.

Consequently, normal invalid flags can win over an already attempted pathname
capture error. A valid captured name that fails lookup returns its lookup
error before output-address validation. Canonical and namespace `EIO` guards
retain their explicitly declared positions.

## Flags and pathname scope

| Normal flag | Value | Effect in this resident component |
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
| Absolute all-slash name, 1..63 bytes | Ignore dirfd and select immutable root inode 3; no `AT_EMPTY_PATH` requirement |
| Other nonempty absolute name | Ignore dirfd, then apply bounded syntax and lookup |
| Nonempty relative name, `AT_FDCWD` | Apply bounded syntax and lookup |
| Nonempty relative name, invalid/missing FD | `EBADF` |
| Nonempty relative name, live regular-file FD | `ENOTDIR`, before bounded syntax |
| Empty with `AT_EMPTY_PATH`, nonnegative FD | FD fast path described above |
| Empty with `AT_EMPTY_PATH`, `AT_FDCWD` | Fixed resident root after normal flags, namespace, pin, writer and output checks |
| Empty with `AT_EMPTY_PATH`, other negative dirfd | `EBADF` after normal flags/namespace checks |

The component accepts repeated leading slashes. An all-slash absolute path
selects the fixed root through the normal admission sequence, including the
complete namespace check. It does not enter the empty-name descriptor shortcut.
Internal or trailing separators after a regular component, `.` and `..`
remain `EOPNOTSUPP`. For a relative form, invalid/regular-FD errors precede
those syntax refusals; absolute forms ignore dirfd first.
Only the fixed resident root is supported as directory metadata. There is
no directory traversal, directory FD, mutable cwd, symlink, mount or general
Linux pathname implementation.

## Publication and preservation

Every component refusal preserves the complete request, user array and state.
Success preserves q and state, changing only the admitted 144-byte output.
No FD/OFD reference, generation, access flag, cursor, inode content or execution
pin is changed. Named lookup requires no free descriptor or generation.

Output may overlap the pathname because all pathname, admission and metadata
reads finish before publication. The last admitted output start is
`0x600f70`. The full interval must lie in the represented user window; there
is no partial output or modeled machine-fault rollback.

| Offset | Bytes | Field | Resident regular file | Fixed resident root |
| --- | ---: | --- | --- | --- |
| 0 | 8 | `st_dev` | 1 | 1 |
| 8 | 8 | `st_ino` | Selected canonical inode 1 or 2 | Stat identity 3 outside canonical slots |
| 16 | 8 | `st_nlink` | Fixed 1 | Fixed 2 |
| 24 | 4 | `st_mode` | `0100600` | `040755` |
| 28, 32 | 4 each | `st_uid`, `st_gid` | 0 | 0 |
| 36 | 4 | Padding | 0 | 0 |
| 40 | 8 | `st_rdev` | 0 | 0 |
| 48 | 8 | `st_size` | Current canonical size, 0..4096 | Fixed 96 |
| 56 | 8 | `st_blksize` | 4096 | 4096 |
| 64 | 8 | `st_blocks` | Fixed 8 units of 512 bytes | 0 |
| 72..119 | 48 | Timestamp pairs | 0 | 0 |
| 120..143 | 24 | Reserved words | 0 | 0 |

The regular-file column retains the qualified resident-copy policy. Its fixed
block accounting reflects the full resident allocation, including when
logical size is zero; fixed nlink does not count dynamic namespace aliases.
The root column is the newly defined immutable virtual-root policy. Neither
column preserves original disk metadata.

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

The historical b835 cwd increment replaced only `native_vfs_newfstatat` and added
`nfat_cwd_emit`. All other **25 complete functions** in that 26-function
component remain byte-identical, including the leading-slash resolver and
regular-file emitter. The resulting b835 source had **56,536 bytes, 27 functions,
143 blocks and 792 operation or terminator lines**. The two direct store
sites remain in the retained emit/write helpers; that emitter added no
store instruction or external import.

The current root-path increment changes only `nfat_path_resolve`. All other
**26 complete functions** are byte-identical to b835. The component has
**56,635 bytes, 27 functions, 144 blocks and 794 operation or terminator
lines**. It changes one exhaustion branch and adds a two-operation root-return
block. The source grows by 99 bytes; stores, public roots, effects, export,
compiler profile and closed-graph admission remain unchanged.

### Exact root-path, cwd and leading-slash inverse order

The author retains the historical `RESOLVE_LEADING_SLASHES` bytes unchanged.
`ROOT_PATH_BEFORE` is the complete exhausted-scan branch to `unsupported()`;
`ROOT_PATH_AFTER` replaces that branch with `absolute_root()` and its literal
inode-3 return block. The forward and inverse helpers require exactly one
expected site. Apply `undo_root_path_delta` before either historical inverse.

| Root-path inverse evidence | SHA-256 |
| --- | --- |
| Complete b835 component recovered | `3da42e312f657d793c0279b5121a57463341e751254ffa139faf2732f604f03d` |
| Historical b835 ABI identity | `ca813fa57f93586db6805958a9167e5e43ef39fc66f11349892bbee85e729d6e` |
| Complete b835 resolver recovered | `52760274f408889126b7c405584a3948c221b02780095c8816c98be68bd9f29b` |
| Current resolver | `472bafff1df7ea883d871d7fcb84cbd9dac0d6eefb55f5d424fc6c9aca958277` |
| Exact `ROOT_PATH_BEFORE` segment | `a3b1fac4ca3315c909427ed8a09fd5a8de7b3dcfbe3176238b2f16a9fad58791` |
| Exact `ROOT_PATH_AFTER` segment | `0054d1ed3097f506332a030c2dccc98f1fa589ff7dda1403cf4549d4296910b4` |

The author retains `CWD_SELECTION_BEFORE` / `CWD_SELECTION_AFTER`,
`CWD_METADATA_BEFORE` / `CWD_METADATA_AFTER`, and
`CWD_UNSUPPORTED_BEFORE` as exact raw entry segments. It derives
`PRE_CWD_ENTRY` with the same function-local value naming used for `ENTRY`.
Use the complete normalized entry for a source inverse:

```python
before_root = author.undo_root_path_delta(current)
assert author.sha(before_root) == author.ROOT_PATH_BASE_SOURCE_SHA256
assert before_root.count(author.ENTRY) == 1
assert before_root.count(author.CWD_EMIT) == 1
before_cwd = before_root.replace(author.ENTRY, author.PRE_CWD_ENTRY, 1)
before_cwd = before_cwd.replace(author.CWD_EMIT, b'', 1)
assert author.sha(before_cwd) == author.CWD_BASE_SOURCE_SHA256
assert before_cwd.count(author.RESOLVE_LEADING_SLASHES) == 1
before_leading = before_cwd.replace(author.RESOLVE_LEADING_SLASHES,
                                   author.RESOLVE_SINGLE_SLASH, 1)
```

After the cwd step, `before_cwd` is byte-identical to the frozen
pre-cwd component, SHA-256
`237f383083a5827574297fedbb5ef683056ebe9cd1a51ecd1d212590864677a5`.
The retained complete entry hashes to
`2bbe2d7d64e8fc122e4c31189ddb1d0f362fc0a595a85a9d9cc7067f2d0b0f7b`.
`compose()` checks the root-path and cwd full-source inverses on every invocation.

The final leading-slash inverse recovers the complete historical source
`29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e`.
The original cwd and leading-slash SHA constants retain their historical
meanings; none is replaced with the current root-path hash.

After the root-path inverse, the same two exact cwd operations can remove
only cwd from an assembled frame,
without altering its selector or any other function. Frame integration adds
one function, from 72 to 73. After the cwd inverse, apply the existing
historical leading-slash proof to the restored 72-function frame, retaining
its original 71-unchanged-function assertion and exact historical hashes.
The root-path inverse must come first, followed by the cwd inverse and that
leading-slash proof; replacing old hashes or relaxing
the historical function-count check would not establish the same lineage.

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

### Current offline checks

The current source has passed author `--check`, the support helper's complete
`binding()` chain, and 17 tests in
[`tests/test_newfstatat_resident_cwd_contract.py`](../tests/test_newfstatat_resident_cwd_contract.py).
It also passes 18 tests in
[`tests/test_newfstatat_root_path_contract.py`](../tests/test_newfstatat_root_path_contract.py).
The contract tests include the exact source inverse, independent 144-byte
field packing, a straight-line source evaluation of the emitter with an
abstract eight-byte writer, output boundaries, overlaps, pure canaries and
seven incorrect-field negative controls. That source evaluation does not
execute compiled HIA or qualify the native writer. The root suite additionally
evaluates the resolver prefix as bounded Python values for every 1..63-byte
all-slash name at three offsets. It verifies the exact byte-read sequence,
no resolver read of NUL, and unchanged component handoff for nonroot names.

The complete pure preflight passes **14,715 fixtures**, each with an authored
expected status. The historical b835 prefix retains all **11,920 identical
fixture inputs**. It includes 1,056 cwd fixtures: 256 flag/dirfd/name
forms; 600 combinations of five pin epochs, five file-size pairs, six FD
occupancy masks, shared/independent OFDs and NULL/first-NUL names; and 200
additional namespace, malformed-state, ordering, shape, overlap and
pointer-boundary cases. The new plan adds **2,795 root-focused fixtures**:
1,764 length/dirfd cases, 384 admitted-flag cases, 108 unknown-flag refusals,
300 file-state/pin-epoch independence cases, 31 namespace cases, 92 output
interval/overlap cases, 22 capture/pointer cases, 38 graph/pin/writer cases,
14 precedence cases, 36 retained syntax refusals and six exact-root shapes.

Exactly 26 historical model results change: **25 `-95` results become root
publications**, and the existing root case with a bad pin changes from `-95`
to `-5` at the execution-pin check. The other **11,894 complete model results**
remain identical, including all request/user/state bytes. Historical group
names and labels remain unchanged to preserve the old fixture identity.

| Expected result | b835 prefix before | Same prefix after | Added cases | Expanded plan |
| --- | ---: | ---: | ---: | ---: |
| Success | 6,776 | 6,801 | 2,552 | 9,353 |
| `EBADF` (-9) | 4,493 | 4,493 | 4 | 4,497 |
| `EINVAL` (-22) | 188 | 188 | 117 | 305 |
| `EIO` (-5) | 124 | 125 | 49 | 174 |
| `EOPNOTSUPP` (-95) | 80 | 54 | 28 | 82 |
| `EFAULT` (-14) | 103 | 103 | 36 | 139 |
| `ENOENT` (-2) | 74 | 74 | 0 | 74 |
| `ENOTDIR` (-20) | 33 | 33 | 4 | 37 |
| `ENOSYS` (-38) | 11 | 11 | 1 | 12 |
| `ENAMETOOLONG` (-36) | 38 | 38 | 4 | 42 |
| Total cases | 11,920 | 11,920 | 2,795 | 14,715 |

The independent oracle predicts **908 empty-cwd publications, 2,577 all-slash
root publications, 4,536 empty-FD publications, 1,332 named-file publications
and 5,362 refusals**. These counts describe expected future native cases.
This increment executed **zero native calls, zero guest boots, zero actual
syscalls and zero compiler invocations**.

The expanded fixture/expected-status digest is
`2a16ca8c443f271ede5c6b9aa6475abf5c2e0f6a660b2c0cfb1d19022eee7508`.
The historical projection of the unchanged b835 fixture inputs restores
`b454a40f6787fe4d939ca6b80ce44a729f22def5da21a914b9405ffbe6c95b10`.
The earlier cwd increment's in-memory comparison against its saved pre-edit
host test confirmed that
all 10,864 original fixture inputs are identical. Exactly four historical
empty-`AT_FDCWD` cases change from -95 to the fixed root result; the other
10,860 complete model results and authored outcomes remain unchanged.
Only `binding()` changes in the support helper; its other nine complete
functions remain byte-identical.

```sh
python3 -B tools/author_x86_vfs_newfstatat.py --check
python3 -B tests/test_newfstatat_resident_cwd_contract.py -v
python3 -B tests/test_newfstatat_root_path_contract.py -v
python3 -B - <<'PY'
import json
import sys
sys.path.insert(0, 'tests')
import vfs_newfstatat_support as support
import test_x86_vfs_newfstatat as test
assert support.binding()['complete_recomposition_byte_identical']
print(json.dumps(test.pure_preflight(), sort_keys=True))
PY
```

All of these checks use ordinary local source and Python models. Their
native-call, guest-boot and actual-syscall counts are each zero.

### Fresh native and guest qualification still required

The minimum integration matrix for this changed source is:

| Layer | Required check | Evidence boundary |
| --- | --- | --- |
| Ordinary component | Compile and gate the exact new source; execute all 14,715 fixtures, compare complete roots, all 144 stat bytes and surrounding canaries, then replay saved observations | Pure model counts above supply expectations only |
| Frame | Rebind component source/ABI/author/support hashes; apply root-path, cwd and historical resolver inverses in that order; retain 73 functions and execute the changed frame | Frozen b835 and older evidence stays attached to its original bytes |
| Usercopy provider | Recompose the provider contract against the new component and exercise complete output admission, overlap and refusal preservation with existing transport guards | The public three-view ABI remains unchanged |
| Focused guest, normal and readonly | Execute bounded all-slash paths with ignored dirfds and both empty-flag settings, alongside existing NULL/first-NUL cwd requests; compare independently packed root records and retain file/refusal controls | Changed expectations or pure plan checks supply no boot or syscall evidence |
| Runtime binding | Bind the final frame/provider source and built image, then rerun the existing general runtime gates against that image | Qualification of a frozen pre-cwd source cannot qualify this increment |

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
directory metadata beyond the fixed resident root, symlinks,
mounted-filesystem metadata, faultable user copies,
concurrency and complete Linux syscall behavior remain open. A future runtime
attachment or changed owner requires its own exact source/image binding and
host/guest evidence. The revised runtime test plan does not supply that evidence.
