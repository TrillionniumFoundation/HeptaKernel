# Copied VTOC cylinder/head numeric arithmetic

Standalone ordinary x86-64 HIA candidate for the pure integer results of
pinned Linux `cchh2blk` and `cchhb2blk` in IBM partition geometry.
This does not access disks, real VTOC records, device geometry, partition
metadata, or s390 hardware. The oracle runs the exact original C arithmetic
on copied numeric fields; it is not an s390-native execution claim.

ABI: 40-byte little-endian snapshot, zero-extended u16 cc/hh and
zero-extended u8 block/heads/sectors; 16-byte result contains the two
u64 original block-number observations. Wrong shape or width returns
adapter -22 as u64 without writing. No real geometry validity is claimed:
zero heads/sectors and head out of supplied geometric range are retained
as original numeric observations.

The original extended cylinder is ((hh & 0xfff0)<<12)|cc; head is hh&0xf.
The largest possible cylinder is 2^28-1, and multiplying by both u8
geometry fields fits u64. No physical address or actual sector request is
constructed. Pinned exact packed struct definitions, original C
O0/O2/UBSan, independent model and two cold native objects agree, including
the complete 65,536-value hh sweep and output above u32.
Five compiled semantic mutations and shape/domain no-write controls
are retained.

    python tests/test_linux_blk_vtoc_geometry_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

This is not a full partition parser, s390 runtime, or whole-Linux acceptance.
