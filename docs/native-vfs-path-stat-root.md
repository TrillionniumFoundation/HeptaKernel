# Resident-root stat/lstat candidate

`src/x86_vfs_path_stat_root.hepta` adds an ordinary HIA owner for Linux syscall
numbers 4 (`stat`) and 6 (`lstat`). It supports the resident root and collapses
leading slashes using the resolver already implemented by the repository's
`native_vfs_newfstatat` owner. This is an additive component. Its ABI explicitly
records `runtime_integrated=false`, `runtime_qualified=false`, and
`full_linux_acceptance="HOLD"`.

## The gap and the Linux reference

The older `native_vfs_path_stat` profile explicitly specifies `-EOPNOTSUPP`
for the root and additional slashes. Its old oracle therefore returns `-95`
for both syscall numbers on `/`, `///`, and `//alpha`. The owned user-page
route adapts these calls to `native_vfs_newfstatat`; that route already resolves
the same three names successfully. The six comparisons are retained as a
regression test. This is a documented old profile limitation and a difference
between routes; the original restricted profile did not promise arbitrary
Linux pathname semantics.

The repository locks Linux at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The candidate follows these specific
source relationships:

| Locked source | Relevant behavior |
| --- | --- |
| [include/linux/fs.h, lines 3240–3247](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/fs.h#L3240-L3247) | `vfs_stat` supplies `AT_FDCWD` and flags 0 to `vfs_fstatat`; `vfs_lstat` supplies `AT_FDCWD` and `AT_SYMLINK_NOFOLLOW`. |
| [fs/stat.c, lines 510–546](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/stat.c#L510-L546) | The syscall entry points resolve metadata before copying the result to the user buffer. |
| [fs/namei.c, lines 2578–2595](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/namei.c#L2578-L2595) | Path walking starts with the root component marker and skips leading slashes; an all-slash pathname ends at that root. |

The ABI stores the Git blob identities of all three files. The fixed root
metadata below belongs to HeptaKernel's resident namespace. Linux's source
does not prescribe these inode, size, or device values for every filesystem.

## Source delta and ABI

The author pins the original newfstatat source, ABI, and author. It privately
renames all 27 functions, changes the entry selector to recognize 4 and 6,
and adds one saved-register adapter. The metadata emitters, pathname resolver,
graph checks, and execution-pin checks are retained. Removing the adapter,
reversing the selector, and reversing the renames must recover the complete
original source byte for byte. A mutation outside that precise delta is
rejected.

The resulting source contains 28 functions, 153 blocks, and 829 operation or
terminator lines. Python authors HIA text and qualification records. The
qualified native HIA compiler produces the machine code.

| Property | Value |
| --- | --- |
| Export | `native_vfs_path_stat_root` |
| Profile | `hepta.hia.program.link-views.v1` |
| Arguments | `q:readbuf`, `user:mutbuf`, `state:readbuf` |
| Exact logical root lengths | 224, 4096, and 9024 bytes |
| Request registers | syscall at 0, pathname at 24, output at 32 |
| Syscall selection | low 32 bits; pathname and output retain all 64 bits |
| Implicit metadata arguments | `AT_FDCWD`; flags 0 for stat and 256 for lstat |
| Output | one 144-byte x86-64 stat record |
| Native object closure | one object, one ABI record, no imports or external call relocations |

The caller's unused `rdx` and `r10` values do not become metadata flags. An
empty pathname remains `-ENOENT` and a NULL pathname remains `-EFAULT`;
`AT_EMPTY_PATH` is not enabled for stat or lstat.

The root record has device 1, inode 3, mode `040755`, link count 2, size 96,
block size 4096, and allocated block count 0. Remaining fields and padding are
zero. The independent oracle serializes these fields separately from the HIA
emitter and compares the complete record and surrounding page.

## Qualification boundaries

`tests/test_x86_vfs_path_stat_root.py` contains 530 fixtures. Its oracle reads
the request, validates the resident graph and namespace, resolves the name,
and independently constructs the expected bytes. It does not use the native
return value or output to decide the expected result. It reuses the original
independent graph and resident-file model, with an explicit root case.

| Fixture group | Calls | Important boundaries |
| --- | ---: | --- |
| Root lengths | 378 | Both syscall numbers, 1–63 slashes, three pathname positions and three output positions, including page boundaries |
| Names | 26 | Root/file paths, repeated slashes, empty names, missing names, unsupported components, and missing NUL terminators |
| Path pointers and capture edges | 18 | NULL, out-of-range and high-bit addresses, end-of-page NUL and non-NUL tails |
| Output pointers and error precedence | 24 | Complete 144-byte bounds and lookup errors before invalid output pointers |
| Overlap | 6 | Output overlaps the pathname only after complete capture |
| Invalid graph and namespace | 10 | Graph validation, capture, and namespace error ordering |
| Syscall width and ignored registers | 34 | High syscall bits and unrelated saved-register values |
| Root shapes and unsupported syscall numbers | 14 | Exact logical sizes and `-ENOSYS` |
| Resident file sizes | 20 | Both inodes at sizes 0, 1, 63, 4095, and 4096 |

The seven source tests include a finite interpretation of every fixture against
the actual HIA source, a deliberately broken output-pointer adapter, exact
source inverse checks, explicit old-route comparisons, and independent
newfstatat argument equivalence. This interpretation performs zero native
calls and no guest execution.

The opt-in host native run is a separate operation. It first verifies the
compiled owner's complete source/tool closure, ABI, original object, native
prelink receipt, and every byte of linked text. It executes the exported HIA
owner on guarded host arrays and compares all three logical roots and all
prefix/suffix canaries after each call. It snapshots every loaded repository
Python dependency, including the transitive graph and inode models, and freezes
the emitted object, shared library, and build report. The complete emitted,
linked, and loaded native text must agree before the first call and after the
last call. It rereads all source snapshots, tools, native files, and the build
report after the campaign. Its deterministic compressed trace retains every
complete before/after image, every actual canary byte, and expected/actual
return value. Saved replay checks the exact ordered 530-fixture inventory and
recomputes expectations from the recorded input using the same oracle. This
replay executes no additional native calls.


The shared library is loaded from a Linux `memfd` after applying `F_SEAL_WRITE`,
`F_SEAL_GROW`, `F_SEAL_SHRINK`, and `F_SEAL_SEAL`. The loader checks the complete
file and seal mask before loading and after the calls. Actual write, shrink,
and grow attempts must each fail with `EPERM`. Both normal completion and
exception paths release the dynamic library before closing the descriptor;
separate caller-exception and missing-export controls verify cleanup without
calling the owner. The retained run records mask 15 and `EBADF` after closure.

A complete campaign contains 446 publications and 84 refusals. The full-root
comparisons cover 7,058,976 bytes; canary comparisons cover 101,760 bytes. These
are component calls on the host. The runner records `guest_executions=0`,
`privileged_executions=0`, and `runtime_integrated=false` even when all native
calls pass.

## Reproduce

The source tests need no compiler bootstrap:

```sh
python -I -S -B tools/author_x86_vfs_path_stat_root.py --check
python -I -S -B tests/test_x86_vfs_path_stat_root.py
```

For actual native execution, supply the locked core compiler and a successfully
qualified link-views compiler directory. Both output directories must be new:

```sh
python -I -S -B tests/vfs_path_stat_root_build_support.py \
  --core-compiler "$HEPTA_COMPILER" \
  --views-compiler-dir "$HEPTA_LINK_VIEWS_COMPILER_DIR" \
  --output build/vfs-path-stat-root-build
python -I -S -B tests/test_x86_vfs_path_stat_root.py \
  --native-report build/vfs-path-stat-root-build/report.json \
  --output build/vfs-path-stat-root-host
```

`tools/vfs_path_stat_root.mk` provides source, build, and host-native targets.
It selects no boot image and cannot promote current102 by itself.

## Minimum current-image integration

The root capability is already present in the current owned metadata route.
The outstanding route is the ordinary frame's local `native_vfs_path_stat`
owner. `tools/author_vfs_frame_path_stat.py` embeds the old 24-function owner;
`tools/author_vfs_frame_newfstatat.py` preserves it and dispatches syscall 262
to the separate newfstatat owner. Merely compiling this candidate cannot change
that local stat/lstat call.

The smallest source integration is an explicit successor frame author that
replaces the complete old local owner with this candidate, changes that
selector's stat/lstat call to `native_vfs_path_stat_root`, and retains an exact
inverse of the existing frame. The new body can remain local to the frame,
so this choice does not require an extra linked object or an invented object
count. The candidate's `pstr_` private names avoid the existing newfstatat
owner's `nfat_` names. The packet layout and ordinary root types remain the
same.

That integration must rebuild and bind the following artifacts:

1. The successor frame source and ABI, its authoring/inverse receipt, its
   native object, and the complete embedded root-stat owner. Original source
   pins stay attached to their historical profiles; successor pins identify
   the changed source explicitly.
2. Every dependent frame receipt, source manifest, native inventory identity,
   prelink admission, and ELF64/ELF32 relocation/text binding affected by the
   changed frame object. If object inventory is retained, verify that fact
   from the newly built image instead of copying its previous count.
3. The matching current image and transport reports, including observers and
   stack bindings. Current102's retained ancestor and appended active caller
   retain their separate identities; neither can be replaced by a fabricated
   old `BUILT` report.
4. A distinct ordinary-root stat/lstat guest profile with the independent
   root/repeated-slash expectations. Existing path-stat campaigns retain
   their documented restricted-profile expectations. Execute the new profile
   on both PC and Q35, and retain the existing owned-metadata regression
   campaigns against the same rebuilt candidate image.

The broader default-promotion requirements remain in
[current102-promotion-obligations.md](current102-promotion-obligations.md).
This component does not add mutable current directories, symbolic links,
mount traversal, general directories, or unbounded Linux pathname handling.
