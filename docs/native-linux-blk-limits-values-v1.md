# Linux block limits: size rounding and divisibility values

Pinned functions `bio_allowed_max_sectors` in `block/blk-merge.c`,
`blk_round_down_sectors` and `blk_valid_atomic_writes_boundary` in
`block/blk-settings.c` are qualified as copied-scalar computations.
The HIA export `native_linux_blk_limits_values_v1` assumes an ordinary
x86-64 LP64 **4 KiB page-size profile**. Other page sizes are not covered.
There are no actual atomic operations, bios, queue operations, or devices.

The 32-byte readonly request has four little-endian u64 fields: sector
count, logical block size in bytes, chunk boundary in sectors, and second
boundary in sectors. All fields must fit u32; logical block size must be a
power of two >=512. The 24-byte result contains three u64 values:
maximum BIO sectors from the u32 byte limit, rounded sector count (floored
at 8 sectors to preserve the Linux 4 KiB page floor), and the 0/1
compatibility of the two boundary sizes. Either boundary zero is accepted
without division. Invalid shape/domain returns -EINVAL as u64 and leaves
every output byte untouched; valid buffers must be separated.

The fixture includes exact original bodies and source-locked round-down,
byte-cap, sector-shift and page-size macros from five Linux files.
The C oracle binds `CONFIG_PAGE_SHIFT=12` and substitutes a minimal
scalar structure rather than an actual request queue. The independent
Python model uses integer division/multiplication for rounding and
remainder for divisibility. Reproduce with:

```sh
python tests/test_linux_blk_limits_values_v1_native.py \
  --compiler /path/to/qualified-disjoint-compiler \
  --build /path/to/empty-build \
  --original /path/to/pinned-source-files
```

The source-file directory contains the five pinned basenames (listed in
the lock). This candidate does not qualify live I/O, device configuration,
other page profiles, or production integration.
