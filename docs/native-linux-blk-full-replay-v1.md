# Full ordinary block-scalar qualification replay

This entry replays fourteen existing native gates on the already-qualified
ordinary HIA compiler and nine full pinned Linux 7.3.4 source files
listed in their seven source locks. It checks the compiler and source
identities before entering any build. Each existing gate recompiles
its real ordinary HIA objects and compares the produced receipt
byte-for-byte with its retained historical receipt. No original
qualification receipt is modified. Exact receipt mismatches cause HOLD,
including differences caused by a changed host linker/compiler.

Two independent fresh local runs of this entry produced identical
aggregate receipts and all fourteen exact gate receipts. A separate
control script verifies the two fresh aggregate receipts and rejects
one changed upstream source and one changed compiler before creating
any build directory. The actual closure-v2 gate also executes all
thirteen prelink provider/caller object mutation controls, including four
same-name wrong-semantic provider objects.

Replay on a qualified ordinary userspace toolchain:

```sh
python tools/replay_linux_blk_scalar_qualification_v1.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --build /path/to/cold-a
python tools/replay_linux_blk_scalar_qualification_v1.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --build /path/to/cold-b
python tools/check_linux_blk_scalar_replay_controls_v1.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --cold-a /path/to/cold-a \
 --cold-b /path/to/cold-b --output /path/to/controls
```

The upstream directory contains these nine pinned basenames:
`blk-merge.c`, `blk-settings.c`, `bio.h`, `blk-integrity.h`,
`blk_types.h`, `blkdev.h`, `log2.h`, `math.h`, and `page.h`.
No unrelated toolchain restore or kernel workflow is invoked. This is a
pure copied-scalar host gate and does not claim any live request, device,
zone, protection policy, privileged code, kernel boot, or production
replacement. A hosted CI run is not claimed by this local receipt.
