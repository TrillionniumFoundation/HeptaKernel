# Copied latency statistic and scale amount observations

Standalone ordinary LP64 HIA candidate for local copied numeric returns
of pinned Linux `latency_sum_ok`, `latency_stat_samples` and
`scale_amount`. This does not collect latency, operate a clock, scale
a real queue, adjust cookie/rate, change scheduler state or access a
device. Only local synthetic numeric fields are used.

ABI: 64 little-endian bytes (Boolean copied SSD selection, u64 total,
missed, mean, zero-extended u32 sample count, u64 target and copied
depth, Boolean up selection); output 24 bytes (Boolean observation,
sample count and numeric amount, u64). Invalid shape, Boolean or count
width returns adapter -22 with no output writes.

The original SSD threshold is max(total/10,1), with strict missed<thresh;
the non-SSD observation is mean<=target and returns the copied u32
sample count. Original copied numerical amount is
max(depth>>(up?4:2),1). No actual scale decision or state transition
is implemented. The union fixture initializes only the selected copied
stat profile. Exact original source, macros and local field projection,
O0/O2/UBSan, independent model and two cold native builds agree.

The one real PLT32 relocation calls the exact separately qualified
`native_linux_div64_u64_scalar_v1(u64,u64)->u64 effects(trap)`
at math PR #442 commit `295ae1c1adec44decc355b1ed949c70a980ae798`,
blob `cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61`.
Source/object hashes and reverse-link order are verified. Five compiled
mutants, missing/same-symbol-wrong provider, typed mismatch, unchanged
non-SSD provider-bypass and shape/domain no-write controls are retained.

    python tests/test_linux_blk_iolatency_observations_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --provider /path/to/linux_math64_div_scalar_v1.hepta --build /path/to/build

This is passive copied arithmetic, not real queue scaling or complete
Linux acceptance.
