# Linux copied BIO/current-size arithmetic

This ordinary LP64 HIA candidate qualifies numeric outcomes of
`bio_has_data`, `bio_no_advance_iter`, `blk_rq_cur_bytes`,
`blk_rq_cur_sectors`, `bio_sectors` and `bio_end_sector`
in copied scalar form. The current BIO iovec length is an already
observed numeric input, not computed by traversing actual bio vectors
or pages. No live request, BIO, page, vector, device, or I/O operation
is implemented.

The input (40 bytes) has five LE u64 fields: normalized BIO-present
flag 0/1, starting sector, BIO byte size, operation flag pattern,
and copied current iovec length. The last three fields fit u32.
The 48-byte output has six LE u64 fields: data predicate,
no-advance predicate, current bytes sign-extended from original int,
current sectors as original unsigned int, BIO sectors, BIO endpoint.
For absent BIO the original request current fields and data predicate
are zero; the otherwise inapplicable BIO-only calculations are
explicitly zeroed by the host adapter. Dataless requests use BIO
byte size rather than copied iovec length. Original x86-64 GCC
32-bit signed conversion and arithmetic right shift for values above
INT_MAX are reproduced; endpoint sector arithmetic wraps u64.
Invalid outer record shape or width returns u64 -EINVAL without
writing. Valid buffers must be separate.

The pinned exact function bodies and enum/macro text execute with a
minimal C structure fixture. The `bio_iovec` adapter returns the
already copied length and makes no actual traversal claim. Two GCC
optimization profiles and an independent Python model compare with
actual native HIA ELF, including compiled mutation controls.
Replay:

```sh
python tests/test_linux_blk_bio_fields_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

Source basenames are listed in the lock; no production integration or
real device processing is claimed.
