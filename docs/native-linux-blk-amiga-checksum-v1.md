# Synthetic copied BE word-list checksum

Standalone ordinary HIA candidate for the exact pinned Amiga local
`checksum_block` summation over synthetic u32 network-order words only.
No actual label, partition data, disk, checksum repair, or parser
integration is performed.

ABI: u64 little-endian count followed by exactly count*4 synthetic
big-endian bytes, count 0..127 (bounded adapter domain corresponding to
the pinned callers' seven-bit count). Output 8 bytes, zero-extended u32
sum. Wrong shape, count or mismatched extent returns adapter -22
without writing. The original source's unbounded count is not passed
out of the fixture domain.

Original arithmetic is BE u32 word decoding followed by u32 wrap
addition, not a cryptographic CRC. The C fixture copies into an
aligned bounded word array, runs the unchanged extracted function on
the defined count, and compares O0/O2/UBSan, independent model and two
cold real native objects. All counts 0..127 and each isolated word bit
are tested; five compiled mutations and shape/count/extent no-write
controls are retained.

    python tests/test_linux_blk_amiga_checksum_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

No claim of full parser, device, or kernel acceptance is made.
