# Linux copied I/O cost coefficient arithmetic

This ordinary LP64 HIA candidate qualifies numerical results of pinned
`calc_lcoefs` / `ioc_refresh_lcoefs` and size-only
`calc_size_vtime_cost_builtin` / `calc_size_vtime_cost` using copied
scalar records. It does not change any live cgroup policy, coefficient
setting, device budget, request scheduling, or accounting.

The 64-byte input consists of eight LE u64 fields: read byte/sec,
read sequential IOPS, read random IOPS, write byte/sec, write
sequential IOPS, write random IOPS, copied stats sectors (u16),
and operation flags (u32). Output is seven LE u64 values (56 bytes):
read page/sequence/random cost coefficients, write page/sequence/random
cost coefficients, and size-only cost. Invalid shape or widths return
u64 -EINVAL with no output write. Valid buffers must be separate.

The source-defined virtual-time second and IOC page size are preserved.
BPS/IOPS zero branches, original unsigned ceil numerator wrap,
the special wrapped-zero BPS pages fallback of 1, per-I/O nonnegative
cost difference, and default zero size-cost for non-read/write opcodes
are retained. Checked native unsigned machine division is observed
in actual HIA ELF; all active divisors are nonzero by the original
numeric branch logic.

The complete original coefficient-refresh and size-cost function bodies
and required enum/macro/division definitions are extracted from six full
pinned Linux sources. GCC O0/O2 with minimal scalar array/request
adapters and independent Python compare actual native HIA outputs.
Replay:

```sh
python tests/test_linux_blk_iocoefs_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The source directory contains the six pinned basenames.
No policy or real device operation is asserted.
