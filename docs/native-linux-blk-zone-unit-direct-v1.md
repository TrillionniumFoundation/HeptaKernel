# Prior copied zone geometry composed with shared scalar units

This ordinary candidate reuses the exact #440 scalar byte-sector and
endpoint provider from 9563e861... and the previous zone math
provider from 585b1d25..., with exact #442 and #434 log/bit
providers. No live zone, block state, actual I/O or control is
accessed. The former copied zone-math adapter is unchanged.
Its original numeric unit shift is replaced by the typed u32 byte
count provider; its copied endpoint plus wrap is replaced by the
typed u64 start/u32 byte endpoint provider. Existing checked shape,
u32 narrowing, inactive/zero behavior and size-zero endpoint bypass
are preserved.

Two cold sets of five ELF objects compile byte-identically and link
in opposite order with seven real PLT32 relocations. All 26,697
historical rows compare original C O0/O2, independent model, exact
previous caller object with the original exact providers, and both
new links. The historical transcript is identical, including 21,684
endpoint-call rows and 808 endpoint wraps. Removal of each of four
providers causes actual linker refusal. Two compiled wrong shared
unit/endpoint provider mutations are exposed with empty bypass,
eight no-write adapter refusals and typed mismatch.

    python tests/test_linux_blk_zone_unit_direct_values_v1_native.py --compiler /path/compiler --original /path/originals --build /path/build --log-provider /path/linux_log2_values_scalar_v1.hepta --bit-provider /path/linux_bit_scan_v1.hepta

This only composes copied numerical geometry; no actual device or
zone operation, kernel replacement or production integration.
