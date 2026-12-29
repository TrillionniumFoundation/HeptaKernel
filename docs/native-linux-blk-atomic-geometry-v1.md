# Copied block size and unit-limit geometry v1

Standalone ordinary LP64 HIA machine-code candidate for the pure numeric
parts of pinned Linux `blksize_bits` and four queue atomic limit accessors.
It neither performs atomic writes nor implements/changes any real queue,
request, device, or I/O capability. Inputs are copied integer snapshots
only, not real kernel structs or addresses.

The ABI is 40-byte little-endian input: size, unit min bytes, unit max bytes,
boundary sectors, maximum sectors; each is a zero-extended u32. The
40-byte output contains order bits, unit min, unit max, boundary bytes,
maximum bytes, each zero-extended u32. The original size precondition
size >256 is preserved; invalid shape/width or size<=256 return adapter
-22 as u64 without a write. Values are not validated as actual queue
configuration: the tests purposely cover arbitrary copied u32 values.

The exact Linux size calculation is order_base_2(size >>9)+9, not a
roundup over original bytes or a floor order. The original unsigned
boundary and maximum sector shifts retain u32 wrap before extension.
The exact source lock, real original C O0/O2/UBSan, independent integer
model and two actual native builds establish scoped parity. Five compiled
semantic mutations and shape/domain refusals are retained.

    python tests/test_linux_blk_atomic_geometry_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

This is not production atomic-write acceptance or whole-Linux completion.
