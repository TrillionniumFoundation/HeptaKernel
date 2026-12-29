# Synthetic IEEE CRC numeric arithmetic

Standalone ordinary CRC arithmetic for synthetic bytes only. The reference
is pinned Linux generic `crc32_le_base`, its generic public/alias
wrappers and `efi_crc32`, with the exact pinned original LE table
generator and polynomial. No actual EFI record, partition/disk data,
checksum repair, full parser, security mechanism or device operation
is performed. The generic C profile is not an architecture-specific
optimized CRC implementation.

Typed ordinary byte provider:
`native_linux_blk_crc32_le_byte_scalar_v1(u32,u8)->u32 effects(trap)`.
The recurrence is equivalent to the original table update. The caller
contains two real PLT32 relocations to that exact pinned provider, one
for the seeded raw IEEE result and the other for the EFI initial/final
complemented result. It accepts 8-byte little-endian zero-extended u32
seed followed by 0..512 synthetic bytes; writes 16 bytes containing
the zero-extended two u32 numeric results. Invalid input/output shape
or wide seed yields separate adapter -22 with no writes.

The exact original generator creates all 256 LE table entries, compared
against an independent zlib one-byte recurrence with canonical table
SHA-256 retained. Original C O0/O2/UBSan and zlib seeded raw/EFI
models agree with two cold linked native builds. The known synthetic
123456789 fixture, empty/max-length cases, incremental chains, direct
typed byte calls, three compiled caller mutants plus wrong same-symbol
polynomial provider, missing provider, typed mismatch and no-write
controls are retained. No protected data or real storage is used.

    python tests/test_linux_blk_efi_crc_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

This is a numeric arithmetic observation only, not an operational
partition checksum, repair, or whole-kernel acceptance.
