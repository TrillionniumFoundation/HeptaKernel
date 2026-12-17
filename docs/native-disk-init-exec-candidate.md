# Native exec candidate capture

The HIA owner captures a complete pathname from the current owned user address
space, resolves it with the existing bounded directory provider, and obtains
the original exec FD planner's admission for that inode. A successful call
publishes a private capsule whose final 9,072 bytes are exactly the input
format accepted by `native_disk_init_exec_image_plan`.

This is a standalone candidate component. It does not replace the process,
close live descriptors, allocate or publish page tables, construct a stack,
modify the saved syscall frame, or add the default syscall-59 route. The file
has not yet passed the image planner's ELF, layout or page checks. Full Linux
acceptance remains **HOLD**.

## Interface and authority

```text
native_disk_init_exec_candidate(
    input: readbuf[9280],
    owners: readbuf[65600],
    work: mutbuf[61216]
) -> u64
```

The released user-views profile gives this signature six machine argument words
and effect mask 30. The imports use existing ordinary contracts and the already
permitted usercopy terminal. No privileged import name or compiler profile is
added.

| Input | Offset | Bytes |
| --- | ---: | ---: |
| Complete saved raw frame | 0 | 160 |
| Current two-row directory snapshot | 160 | 96 |
| Complete canonical FD/OFD/inodes/exec-pin snapshot | 256 | 9,024 |

The original raw-frame source binds syscall offset 112, filename offset 72,
argv offset 80 and envp offset 88. Full `usize` root lengths are checked before
payload access. Shape refusal is `-EINVAL`; any full-width syscall number
other than 59 is `-ENOSYS`. Both preserve the entire work root. The argv and
envp words are retained exactly but are not dereferenced here.

The three resident roots must be physically disjoint and the work root
aligned, exclusive and unpublished. The actual ownership and complete work
extent require separate physical admission. Input must be a genuine current
snapshot, not arbitrary bytes presented as current-task authority. The bound
lifecycle is one BSP, IF/DF clear, no concurrent user execution, filesystem/PTE
writer or reentrant capture. The later transaction must independently bind
the current snapshots, selected image, argument capture, allocation and commit
epoch. Ordinary HIA alone does not prove those physical/runtime preconditions.

## Complete pathname capture

After header admission, only work bytes 13,552 through 61,215 are cleared.
First a zero-byte request traverses the original ownership/planner and terminal
contracts. Then each filename read is exactly one byte. The planner must admit
that entire byte before the terminal is invoked, and the terminal must return
the exact requested count. Inconsistent nonnegative diagnostics become
`-EIO`; negative provider diagnostics retain their full 64 bits.

Every address addition is checked before its read. The first NUL terminates
capture without reading the following byte. At most 4,096 bytes including the
NUL are accepted; 4,096 non-NUL bytes yield `-ENAMETOOLONG`. Inaccessible bytes
or incomplete admission yield `-EFAULT`. Existing owned initial and anonymous
windows are supported, including readable read-only source pages. No fixed
legacy-address shortcut is added.

The complete captured name and zero tail are passed to the existing ordinary
path provider through a private request. Synthetic base/address 4096 rebase
already captured bytes for that bounded parser. These numeric fields neither
dereference user memory nor grant physical authority.

## Exact existing namespace policy

All ten function bodies from `src/vfs_open_existing_path.hepta` remain
byte-identical. The derived provider changes only the program profile header
to released disjoint and adds `exports(open_path)`. It is freshly compiled
from the whole original source, not described as the same object as an old
runtime binary.

The candidate uses the ordinary 4,128-byte request with flags zero and
`AT_FDCWD`. It does not use the separate 4,136-byte name-admission mode.

| Existing rule | Result |
| --- | --- |
| Two 48-byte directory rows; each inode 1 or 2 | Both rows may refer to the same inode |
| Distinct names of 1–31 bytes; no NUL/slash; zero remainder of 32-byte name slot | Invalid directory gives `-EIO` |
| Single component with one optional leading slash | `init` and `/init` may resolve |
| Empty pathname or missing component | `-ENOENT` |
| Root slash, dot, dot-dot, repeated/nested slash | `-EOPNOTSUPP` |
| At most 64 bytes scanned including NUL | NUL at index 63 is parseable; 64 non-NUL bytes give `-ENAMETOOLONG` |

Names are exact bytes, without UTF-8 normalization. Valid rows may contain
leading dots, `...`, spaces, backslashes or non-ASCII bytes. A pathname such
as `/bin/init` is outside this bounded namespace.

Full user capture precedes namespace parsing. An inaccessible byte beyond the
original parser's first 64 bytes can therefore cause `-EFAULT` before its
bounded length error. This is explicit component ordering, not a general Linux
path-resolution claim. No Linux differential pathname experiment is claimed.

Provider return zero denotes protocol completion and can accompany a normal
errno refusal. The owner separately validates response status, the entire
errno, inode 1/2, mode 1, append zero and close-on-exec zero. The private
directory copy is compared against all original 96 input bytes after the
provider returns.

## Original FD admission and candidate binding

The 48-byte FD request consists of version 1, syscall 59, the current complete
exec epoch, resolved inode, complete candidate inode epoch and reserved zero.
The original `native_disk_init_exec_fd_plan` receives this request, all 9,024
canonical bytes and a private 18,384-byte workspace.

That original planner validates the complete FD/OFD/pin graph, checks
`ETXTBSY` for writable descriptions on the candidate, and verifies exec and
close-on-exec generation headroom. Its original `fd_exec_close` provider
changes only a private staged plan. There are no live descriptor closes.

FD admission does not validate the executable format. The existing second
inode can contain a short file and still produce a candidate capsule. The
later image planner remains responsible for its own 4,096-byte file contract,
ELF structure, image layout and generated pages.

## Output, failure, and consumption

| Private capsule region | Offset | Bytes |
| --- | ---: | ---: |
| Header | 0 | 128 |
| Complete raw frame | 128 | 160 |
| Complete directory | 288 | 96 |
| Captured pathname, NUL and zero tail | 384 | 4,096 |
| Original FD request | 4,480 | 48 |
| Complete canonical snapshot | 4,528 | 9,024 |

The sixteen full-width header words are magic `HKEXC001`, version, input
bytes, output bytes, path length including NUL, filename pointer, argv, envp,
candidate inode, candidate inode epoch, exec epoch, file size, syscall 59,
image-input offset 4480, image-input bytes 9072 and reserved zero.

Every fallible operation precedes publication. The complete capsule is first
assembled privately at work offset 47,664. Bytes 8–13,551 are copied into the
output and the ready magic is written last. This is a private single-owner
publication rule, not concurrent atomic visibility or unexpected-hardware-fault
rollback.

**Only return zero from this invocation authorizes consuming the output.**
Every returned error preserves all 13,552 output bytes, even an old success
capsule with a ready magic. That old magic supplies no authority for later
image or stack publication. Private scratch may change after header admission.

The view at output offset 4,480 has exactly the original 9,072-byte image-plan
input. Full frame, directory, pathname and canonical snapshots remain available
to a future freshness/identity gate. This component does not supply the live
exec transaction or its rollback/commit protocol.

## Seven complete objects

| Role | Provenance | Direct external calls |
| --- | --- | --- |
| Candidate caller | New HIA owner | usercopy plan, usercopy, open path, exec FD plan |
| Usercopy planner | Exact qualified original object | anonymous ownership |
| Anonymous ownership | Exact qualified original object | none |
| Usercopy transfer | Exact qualified original kernel-tlb object | none |
| Path | Whole original ten-function body; header/export adaptation | none |
| Exec FD planner | Exact qualified original object | FD exec close |
| FD exec close | Exact qualified original object | none |

Three original reports supply the five reused objects: usercopy plan,
transfer, and exec FD plan. Their existing verifiers and all original bytes
are reread. The path provider is compiled twice with the same qualified
disjoint producer recorded by the original FD report; the caller is compiled
twice with released user-views.

The caller declares five user-view records and four external call sites.
The entire seven-object graph has six external relocations. Whole native text,
all exports including sizes, original metadata section inventories, allowed
relocations and original provider identities are bound. The physical six-word
kernel transfer contract is not replaced with a fabricated typed kernel-buffer
record.

Actual linked native CFGs supply the transitive stack bound. No unmeasured stack
value is inserted. Future placement is the execve syscall path; no boot-stack
admission or stack-budget increase is claimed.

## Boundary tests and retained evidence

An independent Python oracle constructs the full capsule and precise user read
sequence. It retains the original independently authored finite FD model by
exact source hash and whole Python function bodies, and the existing owned-user
memory oracle by exact source hash. It neither interprets HIA nor imports the
new HIA author.

The initial campaign has 155 cases: relative/absolute names, inode identities,
literal byte names, 31/32/63/64/4095/4096 boundaries, cross-page and end-of-window
NULs, missing NUL before a hole, anonymous permissions, full-width pointers and
lengths, full syscall number, malformed directory/canonical graphs, candidate
writers, generation headroom, high-bit epochs/argv/envp, terminal error returns,
random directories and five stale-ready refusal cases.

The native host harness uses the real caller and all five ordinary provider
objects. The production privileged transfer is verified by the component
builder but is never loaded on the ordinary host. A separately identified
copy double supplies registered host pages. Such a run cannot qualify actual
PTE permissions, privilege transitions, page-fault recovery or process
replacement.

The complete bodies of the reviewed exec-vector evidence helpers are retained:
attempts are durably journaled before entry, return counts persist immediately
after return, and every guarded root, user page and raw plan is saved before
comparison. A failed postcondition cannot erase those observations or turn a
completed call back into a reported zero.

```bash
python3 -B tools/author_disk_init_exec_candidate.py
python3 -B tests/test_disk_init_exec_candidate.py \
  --prepare-only --output <fresh-prepared-output>

python3 -B tests/disk_init_exec_candidate_build_support.py \
  --output <fresh-native-output> \
  --user-views-compiler-dir <qualified-user-views-directory> \
  --disjoint-compiler-dir <qualified-disjoint-directory> \
  --usercopy-plan-report <fresh-original-plan-report> \
  --transfer-report <fresh-original-transfer-report> \
  --fd-plan-report <fresh-original-exec-fd-report>

python3 -B tests/test_disk_init_exec_candidate.py \
  --native-report <fresh-native-output>/report.json \
  --output <fresh-host-output>
```

Initial source handoff includes exact author recomposition, Python syntax checks
and a 155-case Python-oracle dry evaluation. The environment disconnected
before formal prepared-file emission and before the final builder-only helper
custody addition could receive a local syntax check. Those limits are recorded
in the delivery index. No HIA native build, host entry, privileged operation,
guest or actual exec transaction has been executed for this new component.
