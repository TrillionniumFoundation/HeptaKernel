# Linux copied numeric unique-tag packing

Pinned `blk_mq_unique_tag`, `blk_mq_unique_tag_to_hwq`, and
`blk_mq_unique_tag_to_tag` combine and split numeric identifiers.
This ordinary native HIA candidate qualifies only the arithmetic on
already copied scalar values. It does not allocate or reserve a tag,
associate a live request, modify tag ownership, access a hardware
context, or perform any device/request/queue operation.

The 24-byte input is three LE u64 fields (u32 range): queue number,
raw signed-int tag bit pattern, and an arbitrary packed unique-tag value.
The 40-byte output contains five LE u64 fields: the encoded tag from
queue/tag inputs, upper and lower u16 parts of the arbitrary packed
input, and upper/lower u16 parts of the encoded result. Original
unsigned u32 shift truncation and low-16 masking are retained even for
synthetic out-of-normal-range queue or negative signed tag bit patterns.
Shape/width-invalid adapter requests return u64 -EINVAL with no output
write; buffers must be valid and separate.

Exact functions and unique-tag enum constants from two pinned Linux
files are compiled at GCC O0/O2 with only minimal scalar structure
adapters. The independent Python integer model and actual native HIA
cover every 16-bit component value and additional extreme/random u32
inputs; compiled numerical mutations test differing packing routes.

Replay:

```sh
python tests/test_linux_blk_mq_tags_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The original directory must contain both pinned full source basenames.
No live tag or production integration is asserted.
