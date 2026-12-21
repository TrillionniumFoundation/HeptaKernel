# Native newfstatat in the disk runtime

## Scope and historical result

The ordinary HIA frame bridge now routes actual syscall 262 to the bounded
`newfstatat` owner. It uses the existing two-file resident namespace, descriptor
graph and fixed 4096-byte VFS user window. Named queries and `AT_EMPTY_PATH`
queries through an existing regular-file descriptor publish the retained
144-byte stat format without opening or closing a descriptor.
The current candidate also defines one fixed resident-root cwd for an empty
pathname with `AT_FDCWD` and `AT_EMPTY_PATH`; it adds neither a directory slot
to canonical state nor mounted-filesystem metadata.
The optional all-slash root increment selects that same immutable identity
for a captured absolute pathname of 1..63 slashes. Its `--root-paths` guest
plan has offline checks but no guest execution credit. The standalone owner
separately passes 14,715 native caller-array calls; that does not qualify the
integrated guest path.

**The 2026-12-12 source-bound attachment passed its native frame and guest campaigns.**
Its historical final matrix contains **30 boots, 890 syscall captures and
880 returns**. The separate frame host campaign contains **2,182 native
entries and 39,206,176 complete-root bytes compared**. The
[runtime receipt](../validation/native-disk-init-newfstatat-20261212.json)
binds these results, the frozen image and the retained earlier attempts.
Whole-Linux acceptance remains **HOLD**.

Those 2026-12-12 frozen images and the historical matrices below contain the
earlier single-leading-slash owner, whose standalone source SHA-256 is
`29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e`.
They do not qualify component candidate
`71cfc7941148670484f485d0b7373caf8d4b4065` or the revised test plan below.
The [leading-slash checkpoint](../validation/native-vfs-newfstatat-leading-slashes-20261221/README.md)
separately records 10,864 actual ordinary component calls and tracks fresh
frame/runtime execution. Component calls are not guest boots or syscall
entries; the test-plan totals below are expectations, not execution evidence.

The [standalone component contract](native-vfs-newfstatat.md) and its
[earlier receipt](../validation/native-vfs-newfstatat-20261212.json) describe
the preceding one-object qualification. That component-only checkpoint did
not attach syscall 262. Its 10,640 host calls remain a separate historical
campaign. The [stat/lstat runtime document](native-disk-init-path-stat.md)
likewise records the earlier image and its own execution counts.

## Current bounded test plan: expected results only

This section describes the unchanged default plan, with `root_paths=False`.
The optional `--root-paths` replacements and their separate totals follow below.

The [focused runtime test](../tests/test_disk_init_newfstatat_runtime.py)
changes the existing `new-double-leading` expectation from `-95` to success
and adds seven requests. It reuses the original page initialization: fill
byte 47 (`/`), `alpha` at offset 32 and `beta` at offset 64. Each request
reinitializes that page through the existing protocol. No guest author,
runtime layout or observation-record format changes are required.

The fixed sizes below refer to the pure-preflight sample files: 2,399 bytes
for alpha and 3,073 bytes for beta before variant A's writes and truncations.
Guest expectations continue to derive initial sizes from the actual frozen
disk payloads, not from guest results.

| Variant and label | Path offset from COPY | Required result | Required size |
| --- | ---: | ---: | ---: |
| A: `new-double-leading` | 30: `//alpha` | 0 | 513 |
| A: `new-triple-leading` | 29: `///alpha` | 0 | 513 |
| A: `new-32-leading-ignore-dirfd` | 0: 32 slashes then `alpha` | 0; signed-low32 dirfd -1 ignored | 513 |
| A: `new-leading-flags-before-output` | 0: 32 slashes then `alpha` | -22; flags 1 before NULL output | No publication |
| B: `new-triple-leading-beta-full` | 61: `///beta` | 0; live regular-file dirfd 0 ignored | 3073 |
| B: `new-32-leading-full-ignore-dirfd` | 0: 32 slashes then `alpha` | 0; dirfd 8 ignored with all slots occupied | 2399 |
| B: `new-leading-capture-limit` | 72: unterminated slash run | -36; capture stops after 64 nonzero bytes | No publication |
| B: `new-leading-flags-before-capture` | 72: unterminated slash run | -22; flags 1 before the retained capture error | No publication |

The success cases join complete 144-byte stat agreement groups and have
independent fixed size assertions. Expected results come from file contents,
request history and the component's Python oracle before any guest runs.

Both variants now have exactly 47 rows. The existing return area ends at
`512 + 47 * 160 = 8032`, within its 8192-byte boundary. The stat area ends at
`8192 + 47 * 144 = 14960`, before the unchanged scratch offset 14976.
Variant A plans 47 captures and 47 returns; variant B plans 47 captures and
46 returns, followed by its retained terminal cleanup observation.

Across the planned PC/Q35 pair for each variant, the model predicts four
boots, 188 captures, 186 returns, 106 newfstatat requests, 132 metadata
requests, four fixed resident-cwd queries and 88 successful stat records
(12,672 bytes). These are planned
totals, not executions, and are not added to any historical matrix below.
Running this plan requires a separately qualified image containing the
leading-slash and resident-cwd owner and fresh source-bound execution receipts.

The earlier frozen source `1a5da050a2de486888cf77b9a042c49cbe4182c7`
passed its separately recorded four-boot leading-slash campaign with
188 captures, 186 returns and 84 stat records. It still refused empty
`AT_FDCWD` requests. Those receipts do not qualify the current cwd candidate.

### Fixed resident-cwd requests

The existing `new-empty-at-fdcwd` slot in variant A uses a NULL pathname;
`new-empty-at-fdcwd-nul` in variant B uses the retained NUL byte while all
eight descriptors are occupied. Both now require success instead of `-95`.
No request or observation slot is added: each variant still has 47 rows.

The expected 144-byte record is independently constructed from device1,
inode3, link count2, mode040755, size96 and block size4096; block count,
UID/GID, timestamps, special-device fields and padding are zero. Size96 is
the two-row resident namespace representation, not an ext2 directory size.
The selected cwd is immutable for this admitted namespace instance. Neither
the execution-pin epoch nor either regular-file size may enter this record.
In particular, inode3 is a metadata identity only: canonical inode addressing
for that number would overlap the execution-pin region and is never used.

The guest observer checks this complete constant record before granting
`fixed_resident_cwd_runtime_qualified`; pure preparation leaves that flag
false. The offline frame tests independently encode raw160/saved128 order,
packet publication, every unchanged context region and the final RAX result.
They cover NULL/NUL paths, overlap, the last valid output interval, full and
empty descriptor tables, varied epochs and file sizes, refusal precedence,
stopped processes and capture errors. They execute no HIA or guest code.

## Optional all-slash root campaign: preparation only

The focused runtime entry accepts `--root-paths`, selecting
`plan(variant, root_paths=True)` and `pure_preflight(root_paths=True)`.
Omitting the option preserves the published default cwd plan; the
[root integration contract](../tests/test_newfstatat_root_path_integration.py)
checks both default plan hashes and the exact two changed rows per variant.
The added scope is bounded root metadata. All other file, cwd, refusal and
lifetime rows retain their positions and inputs.

The option replaces two identity queries in each variant without adding a
row. Each variant still has 47 captures; A has 47 returns and B has 46 plus
its retained nonreturning terminal cleanup. PC and Q35 retain the same four
planned boots. Return and stat storage still end at 8032 and 14960 respectively,
within the existing boundaries.

In the table, pathname and output offsets are relative to `COPY=0x600000`.
`HIGH=0x13579bdf00000000` and `ALLOWED=0x7900` retain their existing meanings.
Every added request expects result zero and the same complete 144-byte
immutable resident-root record as the cwd requests above.

| Variant / replaced identity | Root label | Path offset / captured name | Dirfd and flags | Output offset |
| --- | --- | --- | --- | ---: |
| A / `getpid` | `new-root-single-ignore-dirfd` | 262 / `/` | `HIGH \| 0xffffffff` has signed-low32 dirfd -1; flags 0 | 512 |
| A / `gettid` | `new-root-double-overlap` | 261 / `//` | Live regular-file dirfd 0; flags `HIGH \| ALLOWED` | 261, overlapping pathname |
| B / `getpid` | `new-root-seven-before-open` | 256 / `///////` | Dirfd 8 before any open; flags 0 | 3952, last valid interval |
| B / `getpid-high` | `new-root-seven-full-fd` | 256 / `///////` | Dirfd 0 with all eight slots occupied; flags `HIGH \| ALLOWED` | 512 |

The last request retains a high-bit syscall number, `HIGH | 262`. All four
absolute paths ignore signed-low32 dirfd. Flags 0 exercise root selection
without `AT_EMPTY_PATH`; the allowed-mask cases retain it and the other
admitted bits. The offline frame contract covers every slash length 1..63;
the planned guest rows specifically cover lengths 1, 2 and 7.

Each selected row sets `fill_word=int.from_bytes(b'///////\0', 'little')`.
The [fixture support](../tests/disk_init_runtime_support.py) still encodes
`syscall-plan.bin` as six little-endian u64 words per row, or 48 bytes.
The sixth word supplies seven slash bytes and one NUL; the existing guest
`rep stosq` repeats it 512 times across the 4096-byte user page. The retained
`alpha` and `beta` writes at offsets 32 and 64 do not touch these root paths
at offsets 256..263. Rows without `fill_word` retain their original repeated
single-byte fill encoding. No assembly-template or kernel change is needed
for this input encoding.

### Independent expectations and root ownership

Only the input fill encoding is shared. `expected_from_contents` constructs
its own initial page from the requested fill bytes and retained filename
overlays, then applies the independent Python frame/component oracle before
execution. The integration contract also packs the root record independently,
including the 32-bit mode field. Kernel/native return values, guest return
records and observed metadata never supply expected results.

The selected root is immutable metadata identity 3, outside the two canonical
file-inode slots. The HIA metadata branch dispatches to `nfat_cwd_emit` before
regular-file inode addressing: `768 + (3 - 1) * 4112` would otherwise reach
`PIN=8992`, and the following size read would consume the epoch at 9000.
The root branch performs neither access as inode metadata. Canonical graph,
namespace, execution-pin, active-writer and output checks remain in force;
root selection does not bypass them. No inode slot, OFD or directory
descriptor is allocated, and file sizes, FD occupancy and pin epoch do not
change the root record.

This increment admits only a successfully captured all-slash absolute name
within the existing 64-byte capture bound: 1..63 slashes followed by NUL.
It adds no general directory objects, path traversal or mount resolution.
Dot/dot-dot components and internal or trailing separators after a regular
name remain unsupported. A run of 64 nonzero slash bytes still returns
`ENAMETOOLONG`; a user-window boundary reached before NUL still returns
`EFAULT`.

### Planned totals and separate execution evidence

These totals count both variants on PC and Q35. Metadata requests include
syscalls 4, 5, 6 and 262; each successful stat record is 144 bytes.

| Planned quantity | Default cwd plan | `--root-paths` plan |
| --- | ---: | ---: |
| Boots | 4 | 4 |
| Syscall captures | 188 | 188 |
| Completed returns | 186 | 186 |
| Newfstatat requests | 106 | 114 |
| Metadata requests | 132 | 140 |
| Fixed resident-cwd requests | 4 | 4 |
| Absolute all-slash root requests | 0 | 8 |
| Successful stat records | 88 | 96 |
| Complete stat bytes | 12,672 | 13,824 |

The eight added root requests replace eight identity captures across the
four planned boots; they do not increase capture or return counts.
**The new all-slash guest plan has zero executed boots and zero guest syscalls.**
The standalone component's separately retained 14,715 native calls do not
satisfy this guest requirement. Pure preparation reports zero generated
programs and zero assembler commands. The campaign report keeps
`all_slash_root_path_runtime_qualified=false` until a fresh source-bound guest
execution passes its complete observer; selecting the option or passing
preflight does not grant that qualification.

Separately, the parent has read back the frozen
`b83547170fa662664b949d0a1e85c1751815fe98` cwd campaign: **four actual boots,
188 captures, 186 returns, 106 newfstatat requests, four cwd queries and
88 successful stat records, comprising 12,672 bytes**. Those completed counts
belong to the old cwd source, whose nonempty slash-only paths were refused.
They provide no execution credit for the changed root source, its changed
frame or this opt-in plan. The historical matrices below retain their own
source boundaries and are not increased by either these planned root totals
or a transfer of the b835 results.

### Pure reproduction without campaign artifacts

Run from the repository root. Calling the pure functions directly avoids the
CLI's output-directory and source-snapshot writes:

```sh
PYTHONPATH=tests python3 -B - <<'PY'
import json
import test_disk_init_newfstatat_runtime as guest

for root_paths in (False, True):
    preflight = guest.pure_preflight(root_paths=root_paths)
    activity = {name: preflight[name] for name in
                ('native_calls', 'guest_boots', 'generated_programs',
                 'assembler_commands', 'actual_syscalls')}
    print(json.dumps(dict(root_paths=root_paths, status=preflight['status'],
                          planned_totals=guest.planned_totals(preflight),
                          execution=activity), sort_keys=True))
PY

python3 -B -m unittest discover -s tests \
  -p 'test_newfstatat_root_path_integration.py' -v
```

The documentation check returned `PASS` for both preflights with the exact
totals above and all five execution/activity counters zero. The integration
contract ran **10 tests, all passing**. These checks generate no user program,
invoke no assembler or compiler, and execute no HIA, guest or QEMU code.
For a future source-bound guest execution, add `--root-paths` to the explicit
focused-runtime invocation below using a separately qualified current image
and a fresh campaign directory. No such execution is credited here.

## Frame routing and register contract

The entry retains the same three roots: raw frame160, user4096 and
context13712. Existing process admission and register capture precede the
low32 syscall selector. Syscall 262 follows the metadata packet path alongside
stat(4) and lstat(6); fstat(5) retains its descriptor route. The VM frame delegates
ordinary requests to this same entry.

| Context interval | Bytes | Role |
| --- | ---: | --- |
| 0..96 | 96 | Two resident namespace rows |
| 96..320 | 224 | Captured request128 and namespace96 |
| 320..4512 | 4192 | Retained ordinary I/O arena |
| 4512..13536 | 9024 | Canonical descriptor/inode graph and execution pin |
| 13536..13664 | 128 | Captured register record |
| 13664..13680 | 16 | Result tag and full-width result |
| 13680..13712 | 32 | Single-process state |

The route borrows the saved registers and namespace read-only and the packet
mutably, calls the existing `native_vfs_open_packet` import, and ends those
loans. It then invokes the complete embedded `native_vfs_newfstatat` body
with packet224 read-only, user4096 mutable and state9024 read-only. Result
publication uses the existing full-width frame adapter. The
[frame ABI](../compatibility/x86-vfs-frame-bridge-abi.json) and
[source author](../tools/author_vfs_frame_newfstatat.py) bind the retained
bridge, adapter, fstat and pathname-stat bodies and the complete added owner.
No new public entry, external import or privileged compiler capability is
introduced by this attachment.

| Value | x86-64 register | Raw frame byte offset | Saved request byte offset | Interpretation |
| --- | --- | ---: | ---: | --- |
| Syscall number | RAX | 112 | 0 | Low32 equals 262 |
| Directory descriptor | RDI | 72 | 24 | Signed low32 |
| Pathname pointer | RSI | 80 | 32 | Full64 |
| Stat output pointer | RDX | 88 | 40 | Full64 |
| Flags | R10 | 40 | 64 | Low32 |

This output register differs from stat(4)/lstat(6)/fstat(5), which use RSI. The
optional guest snapshot selector therefore reads the program plan's output
word at offset 24 for syscall 262 and offset 16 for 4/5/6. The complete
160-byte return record is saved before the snapshot logic changes flags.

For an admitted metadata request, the frame publishes the packet, captured
registers and `(1, result)` adapter request even when the component returns
an errno. Only raw-frame RAX changes. The namespace, I/O arena, canonical
graph, execution pin and process state remain unchanged. A successful query
writes exactly its 144-byte output interval; a metadata errno preserves the
complete user window. Outer shape and stopped-process refusals preserve all
three roots. The retained capture-refusal rule clears only adapter16.

## Bounded metadata policy

The component's [source-bound ABI](../compatibility/native-vfs-newfstatat-abi.json)
specifies error precedence as well as successful lookup. Exact root shapes
are checked first, followed by the low32 syscall number, a bounded pathname
capture attempt and the complete canonical graph guard. Graph corruption
therefore returns `EIO` before consuming a retained capture error.

An `AT_EMPTY_PATH` request with a NULL or first-NUL empty pathname and a
nonnegative signed-low32 descriptor takes the FD path before the normal
flags mask or namespace checks. An invalid or missing descriptor returns
`EBADF`; a live descriptor then passes the execution-pin and active-writer
checks before output admission. This path ignores every flags bit after
the empty-path condition is selected.

Other requests first check the normal allowed mask `0x7900`, then the
retained capture result, complete namespace, directory descriptor/path form,
lookup, pin, active writer and complete output interval. All 32 combinations
of the five admitted flag bits are accepted. The no-follow and no-automount
bits have no additional effect in this regular-file namespace; the sync bits
do not provide remote-filesystem or timestamp semantics.

For the leading-slash candidate, a sequence of leading slashes collapses to
one root starting point and ignores `dirfd`. Relative lookup accepts
`AT_FDCWD`; another invalid or missing descriptor returns `EBADF`, while any
live regular-file descriptor returns `ENOTDIR` before the relative path-form
check. With `AT_EMPTY_PATH` and a negative descriptor, an empty path reaches
the normal checks: `AT_FDCWD` selects the fixed resident cwd, and another negative
descriptor returns `EBADF`. Slash-only paths, internal or trailing
separators, dot and dot-dot forms were bounded `EOPNOTSUPP` cases in the
earlier frozen cwd source. The current root increment accepts captured
absolute all-slash names as the fixed resident root, ignores dirfd and does
not require `AT_EMPTY_PATH`. Internal or trailing separators after a regular
name, dot and dot-dot forms remain `EOPNOTSUPP` cases. A missing name or
empty path without the empty-path flag returns `ENOENT`; NULL without that
flag returns `EFAULT`. The scan stops at 64 bytes: no NUL within that bound
returns `ENAMETOOLONG`, while reaching the fixed user-window boundary first
returns `EFAULT`.

Every leading slash counts toward that capture bound. Only after successful
capture does the resolver skip further leading slashes; it checks remaining
length before each read and strictly decreases it on each loop back-edge.
The root increment changes only successful all-slash exhaustion from the
earlier `EOPNOTSUPP` result to inode 3; it does not enlarge the capture bound
or change the retained empty-path, regular-file or refusal rules.

All pathname reads and metadata selection finish before the first output
store, so pathname/output overlap is supported. Queries preserve descriptor
occupancy, cursor positions, reference counts, generations and file contents,
including when all eight descriptor slots are occupied. They observe current
resident sizes after earlier writes and truncations.

Regular-file output retains device1, inode1 or2, link count1, regular-file mode0100600,
size0..4096, block size4096 and block count8. IDs, special-device fields,
timestamps, padding and reserved fields are zero. Namespace aliases do not
change the fixed link count. These values describe the bounded resident
objects; they do not expose the original ext2 inode identity or metadata.

## Historical frozen image and native composition

The recorded historical image has 64 native objects. Relative to the preceding pathname
runtime, only **unlinked object 26**, the ordinary frame bridge, changes.
Unlinked VM object 63, the boot object and all nine compiler identities remain
equal. The new frame has 72 functions and 109,190 text bytes. The final
ordinary graph retains 32 objects, 70 ABI records and 47 call relocations;
the intermediate frame graph retains 68 records and 42 relocations. The
ordinary and privileged admission rules are unchanged.

This object comparison must be distinguished from linked-image comparison:
native spans 26 **and 63** have different hashes in both executable images.
The saved opaque-byte review checks 256 native text spans, 100 recorded
call-byte spans and 12 graph records without interpreting implementation
source or executing a target. It does not establish that linked VM text is
unchanged or independently qualify guest semantics.

| Artifact | Bytes or count | SHA-256 |
| --- | ---: | --- |
| ELF32 | 1,972,112 | `779427f5d9410e0d9094cd2349ab67b3b38c894720551f2dde873add6e0f207d` |
| ELF64 | 1,976,856 | `e8e5dc4632c52958197892aaee14e2793df45059260c6231afb05a6b982fefcb` |
| Unlinked frame object | 1 object | `5cdeeccecf8e5b362627099898e5e8df11a6ac3b62a061e747b1c017febe6a02` |
| Complete runtime report | 229 inputs | `5199def145d935ef2b8258d34ac9b4d8ca4a1cd04b08cf0dc6d4b7fa9024a97e` |
| Native frame host report | 127 inputs | `05f01a1504a45e1675e0a446a35aad142495eb66bd2a483a8e3ed09f9c3a0c37` |
| Focused guest report, r2 | 288 inputs | `66a87fef64e240f8b1ddf9d18d9515e2dcf060aa45bec6c8129e25eea423151f` |
| Pathname regression report, r2 | 285 inputs | `c14c7a6730341847f745e98a92199accb18d82fb7ddc05e4c1ca4e334e6cb7a3` |

The runtime manifest changes from 223 to 229 inputs: 220 unchanged, three
changed, six added and none removed. Both ELF files grow 36,864 bytes. The
kernel ends at `0x3b7000`; the 294,912-byte difference to the existing
`0x3ff000` ceiling is arithmetic, not qualification for later image growth.
The default builder continues to report `BUILT` with
`runtime_qualified: false`; the execution receipts provide the separate
runtime qualification.

## Historical native frame and guest evidence

The recorded native frame campaign passed 2,182 calls against its historical
ordinary graph, retaining all 869 earlier frame cases. Its new group adds
1,313 calls: 1,249 metadata requests, comprising 598 publications and 651
metadata errors, plus 64 outer refusals. This added group compares
23,591,984 full frame/user/context bytes; the full campaign compares
39,206,176. Complete roots and canaries are checked, loaded native text is
reread, and all 127 input identities are retained. The
[frame expectations](../tests/disk_init_newfstatat_support.py) specify raw
capture and context publication independently and explicitly reuse the
earlier independent component semantics. This host campaign has zero guest
entries and does not execute privileged code.

The final guest matrix for that historical source is:

| Campaign | Boots | Syscall captures | Completed returns |
| --- | ---: | ---: | ---: |
| Existing ordinary disk cases, r1 | 12 | 308 | 308 |
| Existing process/fstat cases, r1 | 6 | 150 | 144 |
| Existing mprotect lifetimes, r1 | 4 | 140 | 140 |
| Corrected pathname metadata cases, r2 | 4 | 118 | 116 |
| New newfstatat lifetimes, r2 | 4 | 174 | 172 |
| **Final historical source-bound total** | **30** | **890** | **880** |

Every campaign uses the same ELF32 identity above. The ten nonreturning
calls are terminal exits: six process cases, two pathname cases and two
newfstatat cases. Final reports retain their campaign-specific input sets;
the two affected four-boot campaigns were rerun after the test-only change
described below.

The historical revision of the [focused test](../tests/test_disk_init_newfstatat_runtime.py) ran
two normal disk-loaded `/bin/init` lifetimes on PC and Q35. Its four boots
record 92 newfstatat requests: 48 successes and 44 expected errors. Sixteen
stat/lstat and ten fstat requests give 118 total metadata queries and 74
complete successful stat records, or 10,656 directly compared metadata
bytes. All 172 complete return records are retained, covering 27,520 bytes.

The first lifetime truncates a file to zero, writes through a duplicate
descriptor after a seek, grows it to 513 bytes, and compares newfstatat,
stat, lstat and fstat results. It exercises named and empty-FD lookup,
low32 number/descriptor/flags rules, full-width pointers, normal flags
rejection, empty-FD flags bypass, errors and pathname/output overlap. The
second fills all eight descriptor slots, checks metadata without moving
read cursors or reserving another slot, tests NULL and first-NUL empty
paths and boundary outputs, then terminates through exit_group status66.
Both terminal cases verify descriptor cleanup.

Expected results derive from disk inputs and request history. Final checks
compare complete frame/VFS/process context, canonical state, copy window,
all six initially allocated user frames and existing runtime-owner records.
Return and stat records are saved by the user program; per-call copy-window
digests are also checked. Intermediate complete kernel-state and user-page
bytes are model expectations rather than direct snapshots. QMP observes and
controls execution without writing guest memory or registers. These limits
are part of the claim, not additional unperformed checks.

## Retained failed probe and affected reruns

The first newfstatat campaign passed four boots and 174 captures/172 returns.
A separate old pathname regression then failed its first PC boot after
30 captures and 30 returns. Its old plan used syscall 262 as an unsupported
number and expected `-ENOSYS`. The newly attached kernel correctly returned
zero for that valid named query and wrote inode1/size513 metadata.

The first differing byte was offset48 of allocated data1: the saved RAX
word for plan row22. Read-only diagnosis using the independent component
oracle identified exactly two differing qwords in the complete 16,384-byte
data result: that return and the corresponding user-page digest. Replacing
only those independently derived expectations reconciled every byte. The
failed report and original test source are retained; the failure is not
counted as four boots merely because four had been planned.

The repair changed only the old unsupported-number probe from 262 to 9999
and its label/status key. It retained the expected `-ENOSYS`, every existing
assertion, all case counts and the shared initial-model body. No production
source, native object, compiler, runtime input or image changed. Because
the focused test imports that old test module, both affected campaigns were
rerun against the corrected input identity. Their final **eight boots,
292 captures and 288 returns pass**.

| Retained attempt | Outcome | Actual boots | Captures / returns |
| --- | --- | ---: | ---: |
| First focused newfstatat campaign, r1 | PASS with earlier test dependency | 4 | 174 / 172 |
| First pathname regression, r1 | FAIL: obsolete unsupported-262 expectation | 1 | 30 / 30 |
| Final historical source-bound matrix | PASS | 30 | 890 / 880 |
| **All actual attempts, including history** | **One retained failure** | **35** | **1,094 / 1,082** |

The failed pathname report has SHA-256
`eeda08a288bcd3d769b46b6aa0c2d7bd44b50236fd257bd78ae567443525c79d`;
its data-only diagnosis is
`11827aa49bbe4e37a11d63673d6a3d42a3fea0dcfe689817112b14682753685b`.
The first focused PASS report is
`cbd800d3c4110d6683698dcef0269ed406992447d4e3d5493be8a194b3886827`.
The receipt retains these separately from the final reports. There is no
claim that every first attempt passed.

## Observer preservation and reproduction

The metadata observation option now admits 262 alongside 4/5/6; its default
remains fstat5-only. A separate inverse-edit check reconstructs the previous
support and frame-host hook. Six old generation modes, covering ordinary,
fstat and explicit4/5/6 for both programs, retain identical assembly,
syscall plans, objects and both program ELF forms: 30 equal artifacts.
The existing `frame_dumper` hook is unchanged. Fifteen generated programs
were assembled in that preservation check, including three new selection
examples; none was executed. Its report
`a9833142f61021ea393f69bd992c86f6e000f525f0972854e83723725e685390`
describes the earlier frozen plans and adds zero native entries or boots.
The later unsupported-probe correction remains a distinct test change.

The Make entry points are:

```sh
make disk-init-runtime
make test-native-vfs-frame-bridge
make test-disk-init-newfstatat-runtime
make test-disk-init-runtime test-disk-init-process \
  test-disk-init-mprotect-runtime test-disk-init-path-stat-runtime
```

Use the nine compiler-location variables in [build.md](build.md), plus
`QEMU` and `QEMU_BINARY` when the launcher and actual executable differ.
`DISK_INIT_RUNTIME_OUTPUT` selects the runtime cache.
`DISK_INIT_NEWFSTATAT_RUNTIME_TEST_OUTPUT` selects a fresh focused output
directory, defaulting to `build/disk-init-newfstatat-runtime-guest`.
`VFS_FRAME_BRIDGE_TEST_OUTPUT` selects the host output. Each execution
requires a fresh campaign directory so previous attempts remain available.
The focused Python entry can also consume an already verified build:

```sh
python3 -B tests/test_disk_init_newfstatat_runtime.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu /path/to/qemu-launcher \
  --qemu-binary /path/to/qemu-system-x86_64 \
  --output build/disk-init-newfstatat-runtime-fresh
```

`test-native-vfs-newfstatat` reproduces the separate component campaign; it
has no guest dependency. The CI workflow includes the runtime target and
its evidence directory. This wiring does not claim a completed remote CI
run. Pure preflight, saved-record replay, image comparison and evidence
readback add no native or guest executions to the counts above.

## Remaining boundary

The component remains limited to two resident regular files, one immutable
resident-root metadata identity, eight
descriptors, the fixed user window and one init process on one BSP. General
directory objects and traversal, symbolic links, mounts, statx, original
ext2 metadata, arbitrary or faultable usercopy, concurrent mutation,
scheduling, execve and complete Linux process/filesystem behavior remain
outside this qualification. The existing boot, VM and compiler contracts
are retained; bounded syscall 262 support does not close the whole-Linux
acceptance gate.
