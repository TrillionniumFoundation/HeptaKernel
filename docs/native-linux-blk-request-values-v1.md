# Linux request-size geometry chain — scalar HIA candidate

The pinned Linux `block/blk-merge.c` functions `blk_boundary_sectors`
and `get_max_io_size` compose with `blk_boundary_sectors_left` from
`include/linux/blkdev.h` and operation/flag definitions from
`include/linux/blk_types.h`. This candidate operates on copied numeric
values only. No request submission, driver, queue, device or kernel access
is implemented or tested.

The ordinary x86-64 LP64 HIA export takes 72 bytes, nine little-endian u64
fields: sector offset, physical block size, logical block size, opf bit
pattern, ordinary maximum sectors, WRITE_ZEROES maximum sectors, atomic
maximum sectors, chunk sectors, atomic boundary sectors. The final eight
values must fit u32. Block sizes must be powers of two, each at least 512,
with physical >= logical. This is an adapter domain and not an assertion
that every tuple is a valid real device configuration. For valid separated
buffers the export writes 16 bytes (selected boundary, computed maximum
sector count as little-endian u64) and returns zero. Invalid shape or
domain returns -EINVAL as u64 without modifying output.

The source lock includes actual operation and flag definitions. Arithmetic
branch order preserves WRITE_ZEROES priority over the atomic flag; selection
of an atomic boundary is separate and occurs whenever nonzero and the atomic
flag bit is set. The boundary cap reuses the same pure remainder algorithm
qualified by the earlier geometry component. Endpoint arithmetic masks to
u32 before physical alignment; the logical alignment fallback is retained
when the capped starting offset/endpoint would not advance. The fixture
includes exact selected upstream function bodies and enum/macros, plus
minimal scalar C adapters rather than actual kernel structure layout.

Replay with full source files' basenames in a common directory:

```sh
python tests/test_linux_blk_request_values_v1_native.py \
  --compiler /path/to/qualified-disjoint-compiler \
  --build /path/to/empty-build \
  --original /path/to/pinned-source-files
```

This test compares both GCC optimization levels and an independent integer
model, verifies deterministic cold HIA ELF objects and compiled semantic
negative controls, and qualifies only the copied-scalar arithmetic chain.
