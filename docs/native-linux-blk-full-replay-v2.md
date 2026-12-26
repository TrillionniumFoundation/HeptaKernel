# Full ordinary block-scalar replay v2

This extends, without replacing, the original fourteen-gate replay. It
checks ten source locks covering fourteen complete pinned Linux sources
and the same qualified ordinary HIA compiler, then executes nineteen
existing native gates in a new build location. Every generated gate
receipt is compared byte-for-byte to its own retained historical
receipt, without rewriting those receipts.

Two independent fresh runs matched each other and every historical
receipt. The control entry verifies both aggregates, rejects a mutated
source and compiler before any build directory is created, and checks
the eighteen actual provider/caller negative controls replayed in
provider closure v3 (including the new multi-export provider).

Replay:

```sh
python tools/replay_linux_blk_scalar_qualification_v2.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --build /path/to/cold-a
python tools/replay_linux_blk_scalar_qualification_v2.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --build /path/to/cold-b
python tools/check_linux_blk_scalar_replay_controls_v2.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --cold-a /path/to/cold-a \
 --cold-b /path/to/cold-b --output /path/to/controls
```

In addition to the v1 nine pinned basenames, the source directory must
include `super_types.h`, `sizes.h`, `overflow.h`,
`align.h` from **include/vdso/align.h**, and `minmax.h`.
The exact upstream path and hash are enforced for each basename.

This local ordinary user-space gate invokes no unrelated toolchain
restore or kernel workflow. It proves only the covered copied-scalar
qualification; hosted CI, real kernel request processing, I/O, and
production replacement remain outside this receipt.
