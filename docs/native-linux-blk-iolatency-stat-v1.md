# Copied latency-stat union initialization and summation

Standalone ordinary LP64 HIA arithmetic candidate for the pinned local
`latency_stat_init` and `latency_stat_sum`, including their
`blk_rq_stat_init` and `blk_rq_stat_sum` copied numerical branches.
No actual stat collection, per-CPU memory, latency recording, queue,
timer, scheduler or device is accessed.

ABI: 88-byte little-endian snapshot (mode 0 rotational init, 1 rotational
sum, 2 SSD init, 3 SSD sum, then copied destination/source fields:
mean, min, max, zero-extended u32 sample count, batch; in SSD mode the
first two fields are total/missed). Output 40 bytes with five active
rotational fields or two active SSD values followed by three adapter
zeros. The latter are not claims about original inactive union bytes.
Wrong mode/shape/count width yields separate adapter -22 with no write.

The original SSD branch wraps two independent u64 additions. The
rotational sum checks u32 total count strictly increases before
division; overflow/no-new-count bypass preserves all destination
fields. The original u64 numerator wraps, and source mean / destination
batch handling remain unchanged. Initialization preserves exact
original active fields, rather than zeroing undefined union padding.

The ordinary stat arithmetic is reused from the prior qualified copied
stat candidate under this new source caller. One actual PLT32 relocation
calls `native_linux_div_u64_scalar_v1(u64,u32)->u64 effects(trap)`
from math PR #442 commit `ef8a05240f1408792324d1036584e69fb1ed2fb1`,
blob `b7726b81864d67696159e8697beb1f95e26a1c63`. Source/object and
reverse link order are verified; no duplicate provider is copied.
Original C O0/O2/UBSan, local selected-union projection and
independent model agree with both cold HIA builds. Five compiled
mutants, wrong/missing provider, typed mismatch, no-division bypass and
shape/domain no-write controls are retained.

    python tests/test_linux_blk_iolatency_stat_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --provider /path/to/linux_div_u64_scalar_v1.hepta --build /path/to/build

This is copied numeric arithmetic only, not live latency control or
whole-kernel acceptance.
