# Linux copied zoned-limit numeric result

Pinned `blk_validate_zoned_limits` in `block/blk-settings.c` computes
numeric status and two copied limit values. This HIA candidate qualifies
only those values and preserves original early-return/no-change semantics.
It does not enable/disable real zones or configuration, update a live
queue, issue commands, or access storage.

The 80-byte input is ten LE u64 fields: normalized zoned feature,
original compile-profile selector (0/1), maximum open zones, maximum
active zones, zone write granularity, current max zone append sectors,
logical block size, hardware zone append sectors, chunk sectors, and
maximum hardware sectors. Feature/profile must be 0 or 1, all other
fields fit u32. The profile field is only a host comparison adapter.
The 24-byte output contains original status sign-extended to u64, the
resulting granularity and max zone append sectors. Source-defined
-EINVAL is returned as a numeric output field with the original two
unchanged values; invalid adapter shape/width instead returns -EINVAL
as outer status, leaving every output byte untouched. Valid buffers
must be separate.

Original nonzoned validation, compile-profile check, active/open limit,
granularity floor, and `min_not_zero` special cases are retained.
The exact C source bodies and macro text are compiled at two
optimization levels for both original configuration profiles.
`WARN_ON_ONCE` is represented only by its boolean condition in the
host fixture: warning side effects are out of scope. Actual native HIA
and independent Python models compare the numerical results.
Replay:

```sh
python tests/test_linux_blk_zone_limits_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The source directory contains the three full pinned basenames.
No real device capability or kernel configuration is modified.
