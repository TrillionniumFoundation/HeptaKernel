# Linux block unit sizing — copied scalar HIA arithmetic

This native candidate covers the exact scalar calculation in pinned
`blk_queue_max_guaranteed_bio` and its downstream
`blk_atomic_writes_update_limits` from `block/blk-settings.c`.
The second original function sets four numerical queue limit fields;
the candidate only computes these numeric values on a separated fixed
record. No atomic write or actual queue update, block device, request
submission, transaction or kernel privilege is involved.

The scope is x86-64 LP64, 4 KiB page size (`CONFIG_PAGE_SHIFT=12`).
The 56-byte input consists of seven LE u64 fields: maximum segments,
logical block size, max hardware sectors, hardware maximum write bytes,
hardware minimum unit, hardware maximum unit, hardware boundary bytes.
The first value must fit u16, the remaining values u32. These are copied
scalar values, not a claim all tuples represent usable real queue limits.
The 40-byte output consists of five LE u64 fields: guaranteed BIO bytes,
maximum sectors, minimum unit, maximum unit, boundary sectors.
The candidate preserves original u32 wrap in guaranteed byte length and
hardware sector shift before min and power-of-two floor. A resulting zero
extent is undefined in original `rounddown_pow_of_two(0)`; the adapter
returns -EINVAL represented as u64 without any output write on this or
any invalid record shape/domain. All buffers must be valid and separated.

Exact original function bodies and dependency macro text are pinned from
five full source files. The C harness uses LP64 scalar fields and the
equivalent host `fls_long` adapter, not an actual kernel layout. Test
replay:

```sh
python tests/test_linux_blk_unit_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The original source-file directory contains the five locked basenames.
GCC O0/O2, independent Python and actual native ELF must agree on all
defined inputs, including wrap cases; undefined zero extent is never
passed to original C. Two cold builds and compiled semantic mutation
controls are required. No production replacement is claimed.
