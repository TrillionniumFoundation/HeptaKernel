# Copied zone mask geometry v1

Standalone ordinary LP64 HIA machine-code candidate for the local copied
numeric expressions in pinned Linux `bdev_zone_sectors`, `bdev_zone_start`,
`bdev_offset_from_zone_start`, `bdev_is_zone_start` and
`bdev_is_zone_aligned`. No actual device, zone, request, queue, or feature
flag modification occurs. Local C fixture holds only copied fields.

ABI: 32 little-endian bytes, u64 sector, zero-extended u32 chunk size,
zero-extended u32 copied feature word, Boolean build-profile selector;
40-byte output is size, start, offset, two alignment booleans, each u64.
Wrong shape/width/profile returns adapter -22 as u64 without writing.

The original uses a bit mask rather than modulo; these differ for copied
non-power-of-two sizes. A size of zero wraps size-1 to U64_MAX, hence
start zero, offset original sector, and aligned only for sector zero.
This behavior is kept as a numeric observation, not an assertion that
a queue with an arbitrary size or feature word is valid. The two original
compile profiles check enabled/disabled zoned support, including the
feature bit present under disabled compilation. Three C optimization/
sanitizer profiles, independent model and two cold native builds agree.

    python tests/test_linux_blk_zone_offset_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

Five compiled mutations and shape/domain no-write controls are retained.
This is not real zone operation or production whole-Linux qualification.
