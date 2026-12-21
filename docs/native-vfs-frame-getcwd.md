# Reversible getcwd frame author and build-binding layer

The checked-in `native_vfs_frame_bridge` now routes syscall 79 to the unchanged
standalone fixed-root getcwd owner. **The generated source pair is applied and
the memory build binds its exact inverse and complete owner inputs.** The
source integration now also has a separate, bounded native-frame qualification
for 761 fixed-root cases. The completed standalone native sidecar remains
separate evidence for its earlier source; neither campaign qualifies a guest.

The author, its offline contracts and the build-binding contracts are:

- `tools/author_vfs_frame_getcwd.py`
- `tests/test_vfs_frame_getcwd_author_contract.py`
- `tests/test_vfs_frame_getcwd_binding_contract.py`
- `docs/native-vfs-frame-getcwd.md`

## Exact inputs and proposed identities

The author accepts only the complete pinned predecessor pair or its own exact
candidate pair. It fails on source or ABI drift, partial application, changed
component bytes, noncanonical JSON and modified candidate metadata. Supplied
in-memory byte inputs support pure composition and inversion without filesystem
access.

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| Existing frame source | 160,632 | `3b39c55491cd1e379b5bb16aa58b29da483040a6719bc625ab7cd672941b0d1c` |
| Existing frame ABI | 13,361 | `354783b4dda29c384615ae30479be8707ffc9a7a7c577a217dc3ba6a6dfdc7b8` |
| Standalone getcwd source | 4,137 | `725710b924ec4413d9c1dbe38a11583b5802d6ad0fcec12855bdbea9b999d671` |
| Standalone getcwd ABI | 3,756 | `10b5d3975b80a1de120b83befa3ff52d948f2252a8ddf0c914751a0252cdda3f` |

| Proposed generated artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Frame source | 165,429 | `25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6` |
| Frame ABI, schema `heptakernel.x86-vfs-frame-bridge-abi.v4` | 24,962 | `6b9fda080743fe7d7410efcdcb519bdd368d5ba80388cc69ba7f6547641edef5` |

These generated identities match the installed source pair and the frozen
inputs of the native checkpoint below. The author still derives proposed bytes
in memory and checks predecessor source and ABI hashes again during read-only
entrypoint validation; author checks alone do not grant compilation credit.

The reversible transformation follows the existing
`author_vfs_frame_newfstatat.py` pattern: a bounded wrapper edit, appended complete
owner body, exact inverse and preservation checks. Its current pattern source is
pinned to
`89485735e002e899a77474727633674c40f6dd6776d41be32d089fe5186d4f51`.
The older author is read for that identity but is not imported or executed; its
assertion guard therefore does not prevent optimized read-only checks here.
This author validates the supplied current predecessor directly and does not
rerun the older authors' historical recomposition chain. The normal-Python memory
build binding separately invokes the pinned prior author after exact inversion;
that build-validation entry point still refuses optimized Python.

## Candidate routing and borrowing

The existing wrapper checks root extents and the stopped/malformed process
record, initializes its adapter request, validates and captures the raw frame,
and masks the captured syscall number with `4294967295`. Those blocks and the
complete raw-frame adapter remain byte identical.

The sole edit to an existing block changes the false edge of
`path_stat_number`. Its existing predicates and true edge still select the
pathname metadata packet for low syscall numbers 4, 6 and 262. The new false edge
passes the already masked number and the same raw, user and context roots to
`getcwd_number`.

| Selection | Candidate behavior |
| --- | --- |
| Earlier identity, exit and fstat selections | Existing destinations and arguments retained |
| Path metadata numbers 4, 6 and 262 | Existing packet/selector path retained |
| Low 32 bits equal 79 | Enter the new local getcwd block |
| Every other number reaching the new selector | Enter the unchanged generic dispatch with the same three roots |

The new getcwd block takes a **read-only 128-byte borrow** of context
`[13536, 13664)`, which is the already captured saved-register root. It passes
that borrowed view and the **same user mutable view** to `native_vfs_getcwd`.
The complete two-function standalone body is appended without its standalone
profile/export header; it is local within the existing disjoint-profile frame
object.

The component result is bound as `u64`. The saved borrow ends immediately after
the call and before control reaches `prepare_result`, where the unchanged code
takes a mutable adapter-request borrow and writes the full result. Existing
publication then writes that full `u64` to raw-frame byte offset **112**. There
is no result truncation or new errno translation. The public frame function
continues to return its existing **u32 adapter status**; the syscall result is
published into the raw frame.

Only the two new wrapper blocks and that one fallback edge are introduced. All
**72 other predecessor functions** remain byte identical, as do all old wrapper
blocks except the fallback line in `path_stat_number`. The frame adapter,
resident bridge, path metadata selector and all existing owner bodies are
preserved. Direct calls to the separately exported resident bridge keep their
existing behavior; this proposal adds the local getcwd route only to the frame
wrapper.

The getcwd route calls no packet provider or staging helper and accesses no
canonical FD/OFD/inode state. Its new blocks do not write the process record,
namespace, packet or staging arena. Existing frame capture and result publication
still perform their original saved-root and adapter-request operations; the
proposal does not claim that the entire context remains unchanged on an errno.

## Derived source and ABI expectations

Counts are derived from the complete source, including function/block parsing,
public declarations and call targets. Duplicate function/block names, unresolved
calls and export/import collisions are rejected. Existing source-size limits are
checked explicitly.

| Source measure | Predecessor | Candidate | Delta |
| --- | ---: | ---: | ---: |
| Bytes | 160,632 | 165,429 | 4,797 |
| Functions | 73 | 75 | 2 |
| Blocks | 390 | 405 | 15 |
| Operation and terminator lines | 2,278 | 2,351 | 73 |
| Local static call sites | 291 | 295 | 4 |
| External static call sites | 6 | 6 | 0 |
| All static call sites | 297 | 301 | 4 |
| Public exports | 2 | 2 | 0 |
| Public imports | 4 | 4 | 0 |
| Frame object's declared ABI records | 6 | 6 | 0 |

The byte delta consists of the 4,054-byte unchanged component body, 726 bytes of
new wrapper blocks and a 17-byte increase in the fallback line. Of the 15 added
blocks, 13 belong to the component and two belong to the wrapper. The four added
call sites are the wrapper's local owner call and the owner's three local word
reader calls.

The existing public declarations remain:

- Exports: `native_vfs_resident_bridge`, `native_vfs_frame_bridge`.
- Imports: `native_vfs_open_packet`, `native_vfs_user_stage_in`,
  `native_linux_vfs_dispatch`, `native_vfs_user_stage_out`.
- Frame arguments: `raw:mutbuf`, `user:mutbuf`, `context:mutbuf`, with exact
  extents **160, 4096, 13712** and the existing `u32` public result.

The inherited ordinary graph metadata stays at 32 objects, 68 ABI records,
42 external relocations and prelink capacity 32. These are retained graph
expectations, distinct from this frame object's six public ABI declarations.
No native compiler or prelink gate has measured the proposed frame. This task
provides no new graph or execution qualification.

The new ABI preserves all predecessor fields except schema, source hash and
derived shape. It adds getcwd binding/scope data, a separate `getcwd_authoring`
record and `runtime_qualified=false`. Older `source_lineage` and
`previous_source_lineage` records remain unchanged. The new lineage records
retained function hashes, unchanged block names, component/delta hashes and
derived before/after counts.

## Exact inverse and commands

Source inversion removes the exact complete getcwd suffix and new blocks, then
restores the single original fallback line. The resulting 160,632 bytes must
match the predecessor source hash. ABI inversion removes only the new fields,
restores schema/source hash/shape, and requires the exact predecessor ABI hash.
The candidate is then recomposed and compared completely, so edits to new
metadata cannot hide behind a successful predecessor reconstruction.

Read-only commands from the repository root:

```bash
python3 -I -S -B tools/author_vfs_frame_getcwd.py --preview
python3 -I -S -B -O tools/author_vfs_frame_getcwd.py --preview
python3 -I -S -B tests/test_vfs_frame_getcwd_author_contract.py -v
python3 -I -S -B -m unittest discover -s tests -p 'test_vfs_frame_getcwd_author_contract.py' -v
```

`--preview` validates the candidate, reports both derived hashes and counts, and
writes nothing. It now reports `candidate_installed=true`; an exact predecessor
input reports false. Explicit byte inputs to `compose` and `inverse` are
also pure and do not reread repository files.

`--check` is deliberately stricter: **both generated files must already be the
exact candidate**. Before application, this command exits nonzero with
`candidate is not applied`. The same behavior holds with `-O` and `-OO`; all
checks use explicit requirements, not Python assertions. Installed-candidate
success and candidate-drift rejection are tested with in-memory inputs under
normal and optimized Python.

Normal mode without either flag is an explicit application mode. It constructs
a patch for only the existing frame source and ABI, rereads
the complete input set before invoking `/usr/local/bin/apply_patch`, and checks
the resulting bytes afterward. The source pair was applied by the parent using
that deterministic patch through `/usr/local/bin/apply_patch`; the tests never
invoke application mode. A mismatched source/ABI generation is rejected rather
than silently repaired.

## Offline verification and remaining integration

The author suite has **26 test methods**. It checks pure candidate/inverse identity,
idempotence, exact predecessor and component pins, preservation of existing
functions and blocks, malformed inputs and JSON, partial application, byte and
metadata drift, read-only rechecks and the two-file patch description. It also
checks the isolated author and test entrypoints from `/`, with no site packages
or bytecode writes, and exercises optimized check behavior.

A small Python evaluator walks only the existing scalar selector chain and the
new selector, stopping before any owner executes. It compares **3,102 syscall
values** across six high-word patterns against the predecessor, including the
x32-tagged low word and large low-word values. Separate logical-borrow tests use
a Python owner stub to check the exact saved interval, unchanged user identity,
loan release and preservation of seven full-width return values. Negative
controls change the selected number, borrow address/size/type, user binding,
result width, loan release and forwarded result. These are offline source
contract tests, not HIA or native execution receipts.

The caller must establish that cwd is the existing immutable resident root
**`/`**. This route has no process-specific cwd argument and does not inspect or
validate a namespace to establish that invariant. A caller with a different or
mutable cwd is outside the proposed contract; the layer does not invent an
errno for that unsupported situation. Roots must be accessible, mutually
nonaliasing and stable, with exclusive mutable access to the user view.

The owner interprets the user view as virtual window `[0x600000, 0x601000)` and
writes `/\0` on success, returning raw length 2. Passing the same view through
the frame does not establish guest mapping, fault recovery or real usercopy.
Chdir, mounts, process-specific cwd, general path reconstruction and
deleted/unreachable-cwd behavior remain outside scope.

`disk_init_memory_build_support.frame_source_binding` first verifies the exact
previous author's bytes, recomposes the installed candidate, inverses both
generated files, and independently recomposes that predecessor with the unchanged
newfstatat author. The build's source closure includes both frame authors, the
prior path-stat author, the getcwd source/ABI/support/author and the frame pair.
Existing metadata, provider, relocation and capacity expectations remain intact.
The new 15-test binding suite rejects source, ABI, owner, author and lineage drift,
partial generation and inflated execution claims. The previous 23-test metadata
suite now validates its exact historical stage through the getcwd inverse.

The separate canonical-frame native checkpoint now supplies two fresh frame
compilations, exact changed-object admission and 761 actual frame calls with
complete result-publication checks. It retains 31 dependency objects rather
than rebuilding the whole graph. Guest usercopy/mapping and the immutable
root-cwd precondition still need their own integration evidence. Standalone
native getcwd qualification remains separate from this frame route. The source
tests themselves record zero native execution; the bounded native checkpoint
does not change `runtime_qualified=false`, `runtime_integrated=false` or
`full_linux_acceptance=HOLD`.

## Complete-root frame regression extension

`tests/disk_init_getcwd_support.py` adds an independent frame oracle and a
restricted interpreter for the seven source functions reached by syscall 79.
`tests/test_getcwd_frame_contract.py` adds 29 offline tests. Unlike the earlier
selector-only walk, this extension executes capture, the unchanged getcwd body,
saved-register writes and the full 64-bit result-publication path. Calls to the
independent oracle are disabled during the complete source replay.

The 761-case campaign compares all three complete roots, including opaque
context bytes and process state, and checks redzones and logical loan release.
Its outcomes are 241 successes, 112 ERANGE, 62 EFAULT and 346 outer refusals.
The run compares 13,637,712 root bytes. Mutations cover branch selection,
capacity truncation, pointer truncation, borrow range/type, return width and
loan lifetime. The all-offset oracle sweep covers 4,095 valid two-byte output
positions; the actual finite source campaign samples 30 of those positions
and must not be described as executing all positions.

`tests/test_vfs_frame_bridge.py` now calls `qualify_frame_getcwd` through its
existing complete-root/canary callback. The helper does not load a library or
grant native credit: the caller must establish the exact admitted native graph
and preserve execution evidence. The helper's preview mode reports zero native
calls. Existing non-79 source, the four imports and external providers are
unchanged by this extension.

The expanded isolated callback workflow passes 620 tests in 25 suites plus
three author checks. The [complete-root checkpoint](../validation/native-vfs-getcwd-frame-20261221/README.md)
contains the fresh workflow log, source-execution receipt and a separate 60-call
owned-buffer host Linux reference. These checks do not establish generated
machine-code correctness, guest mapping, owned usercopy or general cwd support.

## Fresh canonical-frame native qualification

The [native checkpoint](../validation/native-vfs-getcwd-host-20261221/README.md)
binds the installed source hash `25ffda3e` and ABI hash `6b9fda08` to two fresh,
byte-identical compiler outputs, then replaces only the frame object in an
immutable 32-object dependency graph. A separate prelink gate accepts 70 ABI
records and 47 relocations before the graph is freshly linked. The previous
frame object is not linked, and historical donor execution receives no credit.

All 761 actual native entries return and pass the complete-root and canary
oracle: 241 root publications, 112 ERANGE, 62 EFAULT and 346 outer refusals.
The raw trace retains all 1,522 before/after events. This is the same bounded
30-offset campaign described above, not execution of every valid offset.
The readback process checks saved bytes and replays the same oracle without
new native calls; it is not an independent semantic proof. Two failed readback
setup attempts are retained alongside the successful corrected readback.

No privileged operation, guest boot, raw Linux reference call or owned-frame
candidate execution is included. The default complete-frame harness, fresh
full runtime build and guest campaigns keep their separate acceptance gates.
