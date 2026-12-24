# Linux queue alignment offsets — scalar HIA v1

This candidate qualifies two pure calculations from pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:
`queue_limit_alignment_offset` and `queue_limit_discard_alignment` in
`block/blk-settings.c`. No actual queue, partition or endpoint is accessed.

The ordinary LP64 x86-64 export reads seven little-endian u64 fields
(56 bytes): sector position, physical block size, minimum I/O size,
alignment offset, maximum discard sectors, discard granularity, discard
alignment. All fields except sector position must fit u32. The maximum of
physical block size and minimum I/O size must be >=512; if maximum
discard sectors is nonzero, discard granularity must be >=512. Returns
0 and writes two little-endian u64 values (16 bytes): the low u32 bit
pattern of the original signed int regular-alignment result and the
unsigned discard-alignment result. Invalid shape/domain returns -EINVAL
represented as u64, with no write. Zero discard maximum returns zero
for discard alignment without evaluating the discard modulus, even
when discard granularity is zero. The stricter domain is the candidate
adapter contract; the original C assumes prerequisites that prevent
zero divisors. All valid buffers must be separate.

Original unsigned addition/subtraction wraps at 32 bits **before** regular
alignment modulo. The HIA candidate explicitly masks to preserve this
ordering. For the discard branch, shifted u32 operands are <=2^23-1,
and the intermediate range fits u32 without wrap. The shared unsigned
remainder algorithm handles both power-of-two and general divisors.

Original C bodies are extracted exactly and compiled with minimal LP64
scalar adapters, not the physical kernel structure layout. Run:

```sh
python tests/test_linux_blk_alignment_values_v1_native.py \
  --compiler /path/to/qualified-disjoint-compiler \
  --build /path/to/empty-build \
  --original /path/to/pinned-linux/block/blk-settings.c
```

The reference is checked independently using Python integer arithmetic,
two GCC optimizations, two cold HIA objects, and compiled semantic
mutants. This gate does not qualify live queue operations, a kernel
driver, architecture portability, or production replacement.
