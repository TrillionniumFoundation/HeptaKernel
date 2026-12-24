# Exact ordinary HIA cross-lane block/provider closure v5

V5 extends the prior exact ordinary eleven-object block closure with
three real typed copied-number callers (statistics, cost scaling,
cost coefficients) and two exact canonical math-provider objects
from [math PR #442](https://github.com/TrillionniumFoundation/HeptaKernel/pull/442).
The full ordinary library now has sixteen independently built objects,
twenty-three exports and twelve actual external typed relocations.
The math source is not duplicated into the block branch. The lock
records exact canonical remote commits/blobs and source/object hashes;
the verifier requires those source files as explicit arguments before
branch integration.

The exact prelink verifier checks twenty-four negative controls,
including missing/wrong math providers, wrong semantic objects with
the same exports, partial multi-export provider, and changed caller.
Three actual missing-shared-provider link controls cover providers
with multiple direct numerical consumers, including the div64 math
provider shared by both cost callers.

The intact object roster links in both orders as one ordinary
user-space library. Nine real direct copied-number callers in each
linked library compare with independent numeric models over 5,000
rows, preserving earlier stack→validation→unit/request/metadata
dataflow and adding copied stats and two cost computations. The
original C parity remains separately retained in each constituent
gate. No original production execution path is claimed.

Replay:

```sh
python tests/test_linux_blk_provider_closure_v5_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --div-u64-provider /path/to/exact-linux_div_u64_scalar_v1.hepta \
 --div64-u64-provider /path/to/exact-linux_math64_div_scalar_v1.hepta \
 --build /path/to/scratch
```

This is ordinary host copied-number linkage, not live loading,
storage, cgroup configuration, budgeting, queue mutation, integrity
policy, or production replacement.
