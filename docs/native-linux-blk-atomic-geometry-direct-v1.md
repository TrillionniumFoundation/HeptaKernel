# Typed direct copied block-size numeric order

This is a separate ordinary native direct variant of the previously
qualified copied `blksize_bits` and four numeric limit accessors.
The historical standalone source, source-lock and receipt are unchanged.
No actual atomic write, live queue, device operation, or capability
change is implemented.

Original 40-byte input and 40-byte output ABI, size>256 and u32 width
domain, and no-write -22 adapter error are unchanged. The original
order_base_2(size>>9)+9 now calls the independently qualified canonical
math provider rather than the old local ceil-order implementation.

* Math #442 commit `dda5b0f47e9d3f5f708390276fc1b3f302db1db3`,
  blob `112f77de9e62c2da859ce146899e3e5fb95bc6e8`:
  `native_linux_order_base_2_v1(u64)->i32 effects(trap)`.
* Bit-scan #434 commit `9f21a045f7edf197d29d37674004d01aa7546d84`,
  blob `f64c03a973f19778d7dfe33166de4872fdf054fc`, the math provider's
  exact fls32/fls64 object.

The caller has one real PLT32 relocation, the canonical log2 object
two real relocations, and the bit object no unresolved symbol. Both
external files are explicit source inputs with fixed source/object
hashes; no duplicate provider is added. The three exact objects link
in forward/reverse order. Missing either provider and wrong typed
signature are refused; two compiled same-symbol erroneous providers
are detected on copied inputs, while the small input FLS bypass is
preserved.

The unchanged 61,680 historical original C O0/O2/UBSan corpus and
independent model match the previous standalone exact native object
and both new linked builds, including original historical transcript
SHA-256 equality. The source lock remains the previous
`native-linux-blk-atomic-geometry-v1-source-lock.json`.

    python tests/test_linux_blk_atomic_geometry_direct_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --log-provider /path/to/linux_log2_values_scalar_v1.hepta --bit-provider /path/to/linux_bit_scan_v1.hepta --build /path/to/build

This is a cross-lane ordinary copied numerical chain, not real atomic
write or whole-kernel acceptance.
