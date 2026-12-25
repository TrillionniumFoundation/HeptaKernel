# Typed ext2 openat v2: admitted parent traversal

`src/ext2_typed_openat_v2.hepta` implements nonroot `..` traversal for the
existing bounded, captured-path, read-only ext2 open operation. A valid
`/dir/nested/../../file` can now open the root file, and a live directory FD
can resolve `../leaf` through its admitted ext2 parent. Inode 2 remains the
mountless root; `..` at that inode clamps to root.

This is a versioned ordinary component. The frozen v1 source, ABI, reference
and existing callers remain unchanged. The default runtime does not select
v2 merely because this component passes its standalone qualification.
This increment does not close whole-kernel rewrite obligations.

## Exact source delta

The author checks the complete v1 source identity before deriving v2:

* 112,963 bytes;
* SHA-256 `1267725c3bedb1484295105bf75ab0a7800438a65883ae00a4c8601f392595d9`;
* Git blob `bf511cfa012dfaff86235aca34efe3fe4beb9122`.

The derivation renames the public export to `native_ext2_typed_openat_v2`,
replaces the nonroot-parent rejection edge in `top_resolve_at_v1`, removes
the rejection block that this replacement makes unreachable, and adds
`top_parent_v2`. The qualified native compiler rejects unreachable blocks;
retaining the obsolete block is not an admissible native derivation.

The author reverses all of those edits and checks exact equality with every
byte of v1. Fifty complete helper functions are retained verbatim. The new
source contains 53 functions, 304 blocks and 1,875 instructions, within the
unchanged disjoint compiler profile. The only imported publication provider
remains `native_ext2_dir_linear`; its original source and entire object are
retained.

For nonroot `..`, the helper admits current-directory metadata and geometry,
scans the complete original directory stream for the two-byte parent name,
admits the selected allocated inode, and requires its actual inode type to
be a directory. It does not use the dirent file-type hint as authority.
The resulting inode re-enters the original traversal loop, so following
components, repeated separators, logical `.`, and a trailing slash retain
their original order of validation.

## Contract and error profile

The public arguments remain `(readbuf image, mutbuf context, readbuf path)`:
an immutable admitted ext2 image, the complete 1,336,192-byte typed owner
context, and the complete 4,096-byte captured pathname. Publication retains
the original FD/OFD allocation, generations, payload copying, mirrors and
request-preservation behavior. Preparation performs no writes.

| Parent condition | Result |
| --- | --- |
| `..` at inode 2 | Root clamp; no parent-record lookup |
| A unique, admitted directory parent | Continue from the parent inode |
| Missing or deleted parent dirent | `-ENOENT` |
| Malformed record, duplicate matching name, invalid inode allocation or metadata | `-EIO` |
| Nonroot parent points to itself | `-EIO` |
| Parent inode is a regular file | `-ENOTDIR` |
| Parent inode is a symlink | Original admission returns `-ELOOP` |
| Parent inode has an unsupported special type | Original admission returns `-EOPNOTSUPP` |

Every new traversal rejection occurs before publication and preserves the
entire supplied context, image and captured pathname. Existing final
publication failure behavior remains part of the frozen v1 contract.

Absolute paths still ignore `dirfd`; relative paths use the admitted live
directory FD or the existing fixed-root `AT_FDCWD` convention. A regular
file before `..` or a trailing slash still yields `-ENOTDIR`.
`O_DIRECTORY`, `O_CLOEXEC`, first-NUL handling and low-32-bit argument
interpretation retain v1 semantics.

The supported ancestry is a single immutable mountless ext2 hierarchy.
This component does not implement mount transitions, concurrent rename,
mutable ancestry, task-local cwd, chroot, symlink following, directory graph
repair, or global cycle detection. The local self-parent rejection is not a
proof that an arbitrary corrupt filesystem is a tree.

## Independent evidence

The retained campaign is
[`validation/native-ext2-typed-openat-v2-20261225`](../validation/native-ext2-typed-openat-v2-20261225/README.md).
Its manifest binds every member of the complete compressed evidence archive.

The fixtures start with authored node and parent-edge facts. The serializer
writes raw ext2 metadata separately from that logical ancestry. A separate
struct-based model reads and admits those bytes; it does not call HIA or
derive expected parent edges from the implementation.

The source suite interprets all 39 complete production functions reachable
from preparation. Only the projection entry symbol is renamed. It has no
imports, synthetic helper implementations, substituted filesystem parser,
or publication model inside the interpreted production closure.

The native suite calls the **complete public v2 export**, including its
unchanged publication implementation and the original linear provider.
It does not substitute the preparation projection for a public open call.

| Check | Qualified result |
| --- | --- |
| New parent corpus | 236 cases across 1,024-, 2,048- and 4,096-byte blocks and both dirent formats |
| Retained parent-free v1 corpus | 216 cases |
| Complete public native calls | 452 |
| Source semantic controls | Four changed branches/spans return an independently detected wrong result |
| Host Linux comparison | Seven actual directory-relative `openat` outcomes |
| Compiler repeatability | Both complete objects compiled twice with `PATH` empty |
| Native prelink | Two objects, three ABI records, one declared relocation |
| Native boundary checks | Complete image, owner context and pathname; complete accessible canaries; protected read-only inputs; guard page at each logical end |
| Published-state oracle | Every byte of the complete expected context compared |
| v2 export stack | 20,056 bytes plus an 8-byte external return |
| Existing stack policy | `3 * (20056 + 8) + 4096 = 64288 <= 65536` |
| New guests / default-runtime adoption | Zero / not claimed |

The two corrupt-root cases start below root using a live directory FD.
They therefore fail while admitting the selected parent, rather than
failing immediately at the initial absolute-path root. The source suite
requires the complete `..` scan to appear in those reference traces.

The native builder uses sealed Linux memfds for the admitted and linked
object bytes. It checks every ABI record, the original provider object,
the exact `rel32` call-site patch, complete concatenated metadata, strict
ordinary ELF loader metadata, and both complete reachable stack graphs
before loading the subject. The linked complete text is compared with
loaded memory before and after all calls. Source inputs and compiler
qualifications are re-read after the campaign.

Native evidence contains `calls.jsonl`, a manifest, and compressed
content-addressed copies of every distinct complete input, expected output
and actual output buffer. Equal buffers may share a blob; full-byte
comparisons happen before any receipt is written. An error, trap, missing
compiler, exhausted disk, or incomplete run is not a pass.

## Reproduction

From the repository root, source checks require Python and a Linux host
for the seven syscall comparisons:

```sh
python3 -I -S -B tools/author_ext2_typed_openat_v2.py --check
python3 -I -S -B tests/test_ext2_typed_openat_v2.py --report /tmp/parent-source/report.json -v
```

Use the repository's qualified restored compiler directories for the fresh
native campaign. `--output` must name a directory that does not yet exist.

```sh
python3 -I -S -B tests/run_ext2_typed_openat_v2_native.py \
  --core-compiler-dir /path/to/qualified-tools/core \
  --views-compiler-dir /path/to/qualified-tools/views \
  --disjoint-compiler-dir /path/to/qualified-tools/disjoint \
  --output /tmp/parent-native-fresh
```

The standalone Make fragment `tools/ext2_typed_openat_v2.mk` also exposes
`check-ext2-typed-openat-v2-source` and
`check-ext2-typed-openat-v2-native`; it can be passed directly with `make -f`.
The latter requires the three `TYPED_OPENAT_V2_*_COMPILER_DIR` variables and
`TYPED_OPENAT_V2_NATIVE_OUTPUT`.

The next integration obligation is an explicit versioned caller/object
graph and default-route adoption with its own lifetime, stack and guest
proofs. These standalone results do not provide those proofs.
