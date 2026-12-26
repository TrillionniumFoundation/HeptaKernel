# Linux copied numerical request statistics

This ordinary LP64 HIA candidate qualifies the local scalar arithmetic of
pinned Linux `blk_rq_stat_init`, `blk_rq_stat_add`, and
`blk_rq_stat_sum` from `block/blk-stat.c`. It does not access real
request latency, queues, per-CPU statistics, timestamps, callbacks,
locks, devices, or live accounting.

The input is 96 bytes (12 LE u64 fields): mode (0 init, 1 add, 2 sum),
destination mean/min/max/count/batch, source mean/min/max/count/batch,
and added value. The two sample counts must fit u32; the remaining
numeric fields fit u64. Output is 40 bytes (LE u64 destination
mean/min/max/count/batch). Invalid mode/width/shape returns u64 -EINVAL
without output writes. Valid buffers must be separate.

All original unsigned wraps are preserved. Add wraps sample count
at 32 bits and batch sum at 64 bits without changing mean. Sum leaves
destination unchanged when the wrapped sample total is no larger than
the old count, and otherwise computes its mean using the original
wrapped u64 numerator divided by the u32 total; source mean is ignored
and destination batch is unchanged. Init returns zero fields except
min=UINT64_MAX. The HIA quotient uses exact bitwise long division
with a nonzero u32 divisor (the original increasing-count guard
ensures it), with intermediate remainder below twice the divisor.

The exact original C statistics bodies, structure definition and LP64
division helpers are extracted from three full pinned Linux files.
Two GCC optimization levels and independent Python arithmetic compare
with real native HIA over edge/random values and actual chained
init/add/add/sum calls on copied numeric records. Replay:

```sh
python tests/test_linux_blk_stat_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The original directory contains the three pinned basenames.
No real queue or production accounting is asserted.
