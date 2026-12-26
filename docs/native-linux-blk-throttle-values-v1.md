# Linux copied numerical throttle allowance and sizes

This ordinary LP64 HIA candidate qualifies copied scalar arithmetic of
`calculate_io_allowed`, `throtl_bio_data_size`, and `sq_queued`
from pinned Linux. It does not actually throttle/dispatch I/O, set
limits, change HZ configuration, update queues or cgroups, or access
a device. The HZ input chooses one of four original compile-profile
comparisons only (100, 250, 300, 1000).

The 56-byte input has seven LE u64 fields: IOPS limit (u32),
elapsed jiffies (u64), HZ profile, operation flags (u32), copied BIO
byte size (u32), copied BPS and IOPS queued counts (each u32).
Output is three LE u64 values (24 bytes): computed allowed IOPS
count, copied BIO data size, and copied sum of queue counts. The
original u64 multiplication wraps prior to division and the quotient
saturates at UINT_MAX. DISCARD size is the original 512-byte special
case. Queue count sum wraps 32 bits. Invalid adapter width/shape/HZ
returns u64 -EINVAL without writing any output. Valid buffers must be
separate.

The actual typed HIA caller imports the independently qualified
canonical math `native_linux_div_u64_scalar_v1(u64,u32)->u64`
from math PR #442 commit `ef8a05240f1408792324d1036584e69fb1ed2fb1`.
Only the exact separate provider source and independently rebuilt
native ELF are admitted, using its retained SHA-256 identities.
The accepted HZ values are always nonzero. The ordinary emitted
caller ELF has a real `R_X86_64_PLT32` relocation. Both link orders
compare exact selected original C functions in four compile profiles
and two GCC optimization levels, plus an independent Python arithmetic
model. Missing provider fails ordinary link and a wrong same-name
numerical provider fails the witness; invalid HZ remains rejected.

Replay:

```sh
python tests/test_linux_blk_throttle_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --provider /path/to/exact-linux_div_u64_scalar_v1.hepta \
 --build /path/to/empty-build --original /path/to/pinned-source-files
```

The original directory contains the five pinned basenames, including
`Kconfig.hz`. No real scheduling or I/O policy is applied.
