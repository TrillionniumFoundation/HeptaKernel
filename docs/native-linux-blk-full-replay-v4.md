# Full ordinary block-scalar replay v4

V4 extends the preserved earlier 14/19/26-gate replay entries to
thirty-four existing ordinary copied-value gates. Twenty-one explicit
Linux source locks cover twenty-three full pinned upstream files;
the two canonical external math source files are also SHA-256 pinned.
Before any build, the entry checks the ordinary compiler, complete
upstream source roster and exact math-provider source identities.

Two independent fresh local runs reproduced every one of the thirty-four
historical gate receipts byte-for-byte and the aggregate itself was
identical. The original receipts and earlier replay entries remain
unchanged. The control script verifies altered source, altered compiler
and altered external math source are all rejected before a build
directory is created. Closure v5 reproduces twenty-four prelink
object-substitution controls and three actual missing-shared-provider
link refusals, including the separately authored canonical div64 provider
used by both copied cost callers.

Replay:

```sh
python tools/replay_linux_blk_scalar_qualification_v4.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --build /path/to/cold-a \
 --div-u64-provider /path/to/exact-linux_div_u64_scalar_v1.hepta \
 --div64-u64-provider /path/to/exact-linux_math64_div_scalar_v1.hepta
python tools/replay_linux_blk_scalar_qualification_v4.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --build /path/to/cold-b \
 --div-u64-provider /path/to/exact-linux_div_u64_scalar_v1.hepta \
 --div64-u64-provider /path/to/exact-linux_math64_div_scalar_v1.hepta
python tools/check_linux_blk_scalar_replay_controls_v4.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --original /path/to/pinned-source-files --cold-a /path/to/cold-a \
 --cold-b /path/to/cold-b --output /path/to/controls \
 --div-u64-provider /path/to/exact-linux_div_u64_scalar_v1.hepta \
 --div64-u64-provider /path/to/exact-linux_math64_div_scalar_v1.hepta
```

The Linux source directory contains the v3 eighteen pinned basenames
plus `blk-mq-tag.c`, `blk-stat.c`, `blk-iocost.c`, `math64.h`,
and `div64.h` from include/asm-generic. The two separately supplied
math files are from exact reviewed commits of math PR #442 as recorded
in the direct caller receipts and closure v5 lock. No duplicate provider
source is added to this branch.

This local gate runs only ordinary copied scalar/string qualification.
It never invokes unrelated toolchain restore, real kernel/device,
privileged I/O, queue, policy, budgeting, timing, accounting or retry
workflow. No hosted CI or full Linux replacement is asserted.
