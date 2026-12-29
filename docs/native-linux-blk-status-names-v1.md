# Linux copied block status labels

This ordinary user-space HIA candidate qualifies exact output values of
`blk_status_to_str`, `blk_status_to_tag`, and `tag_to_blk_status`
from pinned Linux's designated block error table. No actual status is
set on a request, no retry or device behavior is performed.

Input is 48 bytes: a LE u64 status (u8 range), LE u64 tag length (0..31),
and exactly 32 bytes of copied tag. Canonical representation requires
nonzero bytes before the declared length and zero bytes from that length
onward. Output is 96 bytes: four LE u64 fields denoting name-present
flag, name length, tag length, and reverse-lookup status; then two
32-byte zero-padded fields containing name and tag. The source's sparse
status 18 has a NULL name distinct from the empty string for OK, while
its tag returns the original "<null>" fallback. Out-of-table status
returns that fallback for both. Unknown reverse tag returns status 0
as original. Invalid adapter width/shape/noncanonical copied tag
returns u64 -EINVAL without any output write; valid buffers must be
separate.

The exact pinned C table, status constants, errno constants and selected
functions compile at two GCC optimization levels. The host adapter
preserves NULL-vs-empty and copies only labels into fixed output
records. C warning side effects are outside scope. The independent
Python literal table and all 256 u8 status values with known, changed,
truncated, unknown and arbitrary byte tags compare to actual native HIA
machine code.

Replay:

```sh
python tests/test_linux_blk_status_names_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The original directory contains the four full pinned source basenames.
This gate is copied scalar/string lookup only, not device processing.
