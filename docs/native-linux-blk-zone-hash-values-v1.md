# Copied zone numeric hash-size and capacity observations

Standalone ordinary LP64 HIA candidate for the numeric return values
of pinned Linux `disk_zone_wplugs_hash_size` and
`disk_zone_wplug_is_full` on copied scalar fields. No actual hash
table, allocation, live zone plug, write pointer, queue, request,
device or state transition is performed.

ABI: 48 bytes little-endian, zero-extended u32 hash bits, zone count,
normal capacity, last capacity, zone number, and copied offset; output
16 bytes (u32 hash size and Boolean capacity comparison, widened to u64).
Original 1U<<bits is evaluated only for bits0..31. Larger shifts are
refused before original or native execution; wrong shape/width also
returns adapter -22 without writing. Zero zone count preserves the
original unsigned n-1 wrap; original strictly-less selection and
inclusive capacity comparison are retained. These are arbitrary copied
numeric inputs, not a valid real zone configuration.

Original pinned source functions and full field-declaration source pins,
local scalar projection fixture, O0/O2/UBSan, independent model and
two cold native objects establish parity. All 0..31 shifts and 32..255
undefined-shift refusal controls, five compiled mutants, and input
shape/width refusals are retained.

    python tests/test_linux_blk_zone_hash_values_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

Not an allocation or live zone-management implementation, nor full kernel
acceptance.
