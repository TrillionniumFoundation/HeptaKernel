# ARM original Kconfig include recovery and evaluation

The first actual pinned ARM Kbuild `defconfig` attempt failed because the
sparse checkout omitted `arch/arm/Kconfig-nommu`. The root `arch/arm/Kconfig`
contains this `source` directive under `if !MMU`, which still needs to be parsed
by Kconfig. This file is the one tracked basename starting `Kconfig` but not
matching the earlier bounded lexical selection `Kconfig` or `Kconfig.*`.
The original failure, raw log digest and normalized failure log are preserved.

On a distinct sparse source copy, Git restored the precise original blob
`36c80d3dd93f2fe64f83d21482ba74fe9fe8cf88`, independently checked against
`git ls-tree` and `git hash-object`. The fixed Linux commit and root tree did
not change; 4,454 materialized leaves (one additional original leaf) and all
1,942 original lexical candidate paths were verified. Actual Kbuild evaluated
include rows in each of the three ARM profiles contain the restored blob at
that exact path. This is a real evaluated dependency outside the lexical
candidate scope, not a change to the old count or proof of complete Linux
inventory.

ARM GCC identified `arm-linux-gnueabihf`, and the actual original Kbuild
`defconfig` selected `arch/arm/configs/multi_v7_defconfig`. The target compiler
and relocatable linker emitted ELF machine 40, 32-bit little-endian, for the
original default probe and each resolved configuration.

| Original profile | Serialized symbols | Active assignments | Explicit unset | `y` | `m` | Parsed dependencies |
|---|---:|---:|---:|---:|---:|---:|
| defconfig | 8,906 | 4,054 | 4,852 | 2,979 | 957 | 1,758 |
| allnoconfig | 725 | 348 | 377 | 293 | 0 | 1,758 |
| allmodconfig | 15,681 | 15,424 | 257 | 4,883 | 10,267 | 1,758 |

All three original initial/cold `.config`, `auto.conf`, and `auto.conf.cmd`
files were byte-identical. Original upstream `make testconfig` collected and
passed 21/21. The same independent cross gate source and the original negative
controls remain unchanged from the preceding ARM64/RISC-V checkpoint.

The 50-member artifact retains exact config/auto.conf bytes, actual resolved
maps/include rows, target ELF probe bytes, original result report, both failed
and successful path-normalized logs and source/package identity records. Only
the original absolute `srctree` guard in the generated dependency file is
normalized, as in the previous checkpoints; the raw equality hashes and exact
parsed dependency rows are retained.

```sh
python3 validation/linux-kconfig-evaluated-cross-20261224/replay.py \
  validation/linux-kconfig-evaluated-arm-20261224
```

This ARM qualification adds one physical directory and three tested Kbuild
configurations, not a kernel build/boot or HIA implementation, and leaves
`inventory_complete=false` and `full_rewrite_complete=false`.
