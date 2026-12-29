# Full ordinary block-scalar replay v3

This revision preserves the earlier fourteen- and nineteen-gate replay
entries and extends the current ordinary copied-value qualification to
twenty-six independent gates. Sixteen explicit source locks cover
eighteen complete pinned Linux source files. The compiler identity,
full source union and all historical receipt paths are checked before
any build. Each constituent gate is rebuilt and its complete generated
receipt compared byte-for-byte to its retained historical receipt.

Two independent fresh local runs reproduced all twenty-six exact
historical receipts and identical aggregates. The separate control
entry rejects altered source and compiler before any build directory
is created, and verifies the eighteen prelink object substitution
controls and two actual missing-shared-provider link refusals executed
by closure v4 in both runs.

Replay:

```sh
python tools/replay_linux_blk_scalar_qualification_v3.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --build /path/to/cold-a
python tools/replay_linux_blk_scalar_qualification_v3.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --build /path/to/cold-b
python tools/check_linux_blk_scalar_replay_controls_v3.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --cold-a /path/to/cold-a \
 --cold-b /path/to/cold-b --output /path/to/controls
```

The source directory contains the v2 fourteen pinned basenames, plus
`blk-mq.h`, `blk-core.c`, `errno-base.h`, and `errno.h` (the
last two from include/uapi/asm-generic). Exact source hashes and paths
are enforced. Prior receipts are never rewritten.

This gate invokes only ordinary copied scalar/string qualification,
not unrelated toolchain restore, kernel workflow, privileged operations,
actual I/O, retry, queue, zone, or integrity configuration. A hosted CI
run or full kernel replacement is not asserted.
