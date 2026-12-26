# Linux copied block operation names

Pinned `blk_op_str` and `str_to_blk_op` from `block/blk-core.c`
map an operation enum to a label and a label back to an enum value.
This ordinary HIA candidate only copies these numerical/string lookup
results. It does not execute an operation, issue a command, access a
driver/device, or mutate a request.

The input (48 bytes) has a LE u64 operation bit pattern (u32 range),
LE u64 label length (0..31), and a 32-byte canonical label record.
All active label bytes must be nonzero; declared-length and trailing
bytes must be zero. The output (48 bytes) contains two LE u64 values:
returned label length and reverse enum value, then a zero-padded
32-byte copy of the label. Invalid shape, width or canonical label
representation returns u64 -EINVAL with no output write.
Valid buffers must be separate.

The exact pinned sparse operation table is retained: missing entries
and out-of-table values return "UNKNOWN" and unknown reverse labels
return REQ_OP_LAST (36). The C original is compiled at GCC O0/O2 with
ordinary GNU inline semantics and the pinned enum definition.
The independent Python literal map and actual native HIA cover known,
sparse, out-of-table and arbitrarily byte-modified labels, including
full u32 input extremes. Replay:

```sh
python tests/test_linux_blk_op_names_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The original directory contains the two pinned full source basenames.
No live I/O or production replacement is claimed.
