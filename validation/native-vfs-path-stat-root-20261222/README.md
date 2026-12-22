# Native HIA resident-root stat/lstat evidence

This batch adds `native_vfs_path_stat_root`, an ordinary HIA owner for Linux
syscalls 4 and 6. It handles the resident root and leading slash collapse through
the pinned newfstatat resolver. The exact successor-source inverse and ABI are
checked by `tools/author_x86_vfs_path_stat_root.py`.

## Retained execution

The qualified HIA compiler compiled the complete source twice on `ai395`; both
objects were byte-identical. Native prelink admitted one object and one ABI record,
with no external imports or call relocations. Every emitted, linked and loaded
text byte was bound before and after execution.

The final sealed-library campaign made **530 actual native calls**: 446 complete
metadata publications and 84 expected refusals. It compared 7,058,976 root bytes
and 101,760 actual canary bytes. The final runner SHA256 is
`f88202d510bee7986553472536682f8eaaec421f58e58d47ba87fcccf95248b9`.

The loader used a Linux memfd with all four required seals (mask 15); actual
write, shrink and grow probes each returned EPERM. Normal completion, an injected
caller exception and a missing export closed the library and file descriptor.
The latter two cleanup controls executed zero additional owner calls.

Seven source tests independently interpret all 530 HIA fixtures and check the
exact predecessor inverse and six old-profile root-path comparisons. Saved replay
recomputes the exact ordered fixture inventory from complete recorded roots and
canaries. Seven changed-evidence controls—return, input, output, canary, missing
record, order and extra record—were all rejected. Replay adds zero native calls.

`native-evidence.tar.xz` contains all 287 regular members: the original build,
object and linked library, the final host trace and 94 source snapshots, loaded
text before/after, raw commands and logs, cleanup controls, complete replay refusal
inputs, and the retained core/views toolchain files. The toolchains were restored
from their qualified historical archive and validated against repository locks;
this batch's source compilation and host execution are new. Historical toolchain
records are preserved with their original paths and are not relabelled as a new
bootstrap. The first host run's driver is retained as source/build provenance;
its calls are not added to the final 530-call count.

## Read the saved evidence

From the repository root, use a new output directory:

```sh
python3 -I -S -B validation/native-vfs-path-stat-root-20261222/recheck.py \
  --archive validation/native-vfs-path-stat-root-20261222/native-evidence.tar.xz \
  --manifest validation/native-vfs-path-stat-root-20261222/manifest.json \
  --output /tmp/heptakernel-root-stat-readback
```

The reader rejects unsafe, duplicate, extra, missing, nonregular or changed archive
members, verifies every size/mode/SHA256, and replays the saved traces with their
archived oracle. `archive-readback.json` records this completed readback.
The archive is 763,108 bytes, SHA256
`b3fe17dbcb994c8aefc2636a6862410bee889934098759c50640284a964bf485`.

For fresh execution, follow [the component build and host instructions](../../docs/native-vfs-path-stat-root.md).
The committed workflow bootstraps the locked core/kernel/views compiler chain and
runs the source and native component campaign. Its presence does not assert a
completed GitHub Actions run.

## Scope

The parent source revision is `b3f7cc21ade77ce84e8ae1aa5de0d2463bf5fd19`, with the
explicit new component sources recorded in the manifests. The component source
SHA256 is `713f3e3089bbb64365b2909c1d1a3263faed00908312144a2cc43f102357a5b4`.
The primary executor's lost pre-recovery files are not included or counted.

This evidence qualifies a host component. Guest executions and privileged
executions are zero; `runtime_integrated=false` and full Linux acceptance remains
`HOLD`. The ordinary-frame successor and actual image integration have separate
qualification gates. The broader promotion obligations remain in
[current102-promotion-obligations.md](../../docs/current102-promotion-obligations.md).
