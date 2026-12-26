# Copied zone descriptor numerical observations

Standalone ordinary LP64 HIA candidate for the local copied numeric
results of pinned Linux `disk_zone_is_last` and `blk_zone_wp_offset`.
No write pointer is read from or applied to a real zone; no real zone
condition, zone write, queue, device or parser operation occurs.

ABI: 40 bytes little-endian, copied u64 start, length, write-position
observation, capacity, and zero-extended u8 condition; output 16 bytes,
last boolean and zero-extended original u32 offset/sentinel. Wrong shape
or condition width returns adapter -22 as u64 without output writes.

Original last check wraps start+len at u64 before comparing inclusive
capacity. Original offset for copied condition codes 2,3,4,255 wraps
u64 subtraction before narrowing to u32. Code1 returns zero; all other
codes return UINT_MAX, including reserved codes. This reproduces numeric
return values only, not whether an actual zone record is valid.

The C fixture retains original source enum and complete 64-byte descriptor
declaration, exact fields and source functions, operating on synthetic
values and local copied capacity. Three original C profiles, independent
model, real two-cold HIA objects, all256 condition codes, five compiled
mutants and shape/width no-write controls are retained.

    python tests/test_linux_blk_zone_observations_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

This is not actual zone management or whole Linux acceptance.
