# Linux block geometry — scalar HIA v1

This candidate qualifies the pure arithmetic of `blk_boundary_sectors_left`
and `queue_max_bytes` (including its `queue_max_sectors` dependency) from
Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It is not a
kernel driver, request-queue implementation or integration.

The ordinary LP64 x86-64 HIA export `native_linux_blk_geometry_values_v1`
takes a 24-byte read-only little-endian record of three u64 fields:
sector offset, boundary sectors (nonzero and <= UINT32_MAX), and queue
max sectors (<= UINT32_MAX). It returns 0 and writes a 16-byte little-endian
record: boundary sectors left and capped queue maximum bytes, each u64.
Bad record sizes or out-of-domain values return -EINVAL represented as
u64, preserving all output bytes. Linux's original boundary zero case is
outside its defined arithmetic domain; the explicit refusal is the candidate
adapter contract, not a changed Linux error return. Inputs and outputs
must be separate valid buffers.

For a power-of-two boundary the candidate uses a mask. Otherwise it
uses exact 64-bit unsigned binary remainder; each intermediate is less
than twice the u32 divisor, so no u64 overflow occurs. Queue byte
conversion clamps to INT_MAX >> 9 before shifting. Original functions
are pinned byte-exact in the fixture; the C oracle substitutes only
minimal scalar dependency and structure adapters (not the actual queue
layout). The independent Python reference uses integer remainder and
division. Replay:

```sh
python tests/test_linux_blk_geometry_values_v1_native.py \
  --compiler /path/to/qualified-disjoint-compiler \
  --build /path/to/empty-build \
  --original /path/to/pinned-linux/include/linux/blkdev.h
```

The compiler SHA-256 is fixed in the test; two independent cold builds
must produce identical ELF objects. The gate requires no undefined
symbols or shared-library runtime dependencies. All scalar outputs
must match both original C optimization levels and an independent model.
The receipt records boundary/shape refusals and five compiled semantic
negative controls. It does not assert kernel I/O, a live request-queue
layout, architecture portability or production replacement.
