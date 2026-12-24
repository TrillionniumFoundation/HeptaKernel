# Copied segment offset and alignment geometry v1

Standalone ordinary machine-code calculation of pinned Linux
`bio_split_alignment`, `bvec_seg_gap` and `bvec_gap_to_prev` (including
the latter's original numeric helper). No actual BIO, page, DMA mapping,
address, device, request operation, queue, or kernel access occurs.

ABI: 56 little-endian bytes (six zero-extended u32 values: copied operation
number/flag word, logical block size, zone write granularity, previous
offset, previous length, next offset; one u64 boundary mask); 24 bytes
result alignment, numeric gap, and gap boolean. Wrong shape or wide input
where original has u32 yields adapter -22 as u64 without writing.

The original direction predicate observes the low bit of the copied
operation number, not actual I/O. Original previous offset+length wraps
as u32 before combining with next offset and the LP64 mask. High mask bits
above bit31 cannot affect this predicate. Both zero-mask helper paths,
zero granularity, and arbitrary copied numeric fields are tested without
claiming a valid queue configuration. The independent original C fixture
keeps the exact enum, mask definitions and helpers; local structs carry
only copied values, not pages or pointers to kernel memory.

    python tests/test_linux_blk_segment_geometry_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

Three original C compilation profiles, independent model, two cold native
objects, five compiled semantic mutations, and shape/domain no-write
tests are retained. This is not whole Linux or device acceptance.
