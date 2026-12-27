# Linux mixed-width integer checked arithmetic values

The original Linux v7.3.4 overflow.h is content/blob locked at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. This separate ordinary numeric candidate covers all 8x8x8 operand-A, operand-B and destination type combinations across u8/u16/u32/u64/i8/i16/i32/i64 for each original check_add_overflow, check_sub_overflow, check_mul_overflow and check_shl_overflow (2,048 operation/type combinations). It is not a memory address, allocation, pointer, device or privilege implementation.

Original compiler builtins use exact operands and destination representability, not usual C mixed-sign promotion. A typed sign/magnitude representation preserves each mathematical operand, addition/subtraction yields exact magnitude plus carry, and multiplication uses the previously qualified actual shared high/low product provider. The destination's signedness and width select the precise positive or negative magnitude bound; the attempted destination result bits are projected independently, sign extended when signed. Thus both the original overflow flag and stored truncated result remain correct even when the result does not fit. For example u64 0 + i64 -1 to u64 stores UINT64_MAX but flags overflow, whereas i8 -128 times u8 255 to i16 stores -32640 without overflow.

The original check_shl_overflow macro instead determines shift validity from destination width. Invalid counts produce the zero-shift attempted value, with flag true. Nonnegative valid counts still flag negative original input, signed negative destination, or lost bits on reversal. Noncanonical typed encodings, unknown op/type, and malformed lengths are adapter refusals without writing. Numeric overflow itself is a successful attempted-result/flag output, not an adapter error.

Reproduce using ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_mixed_integer_overflow_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The test deterministically generates 2,048 actual original C macro instantiations from locked source (generated C SHA retained), compiling all in GCC O0/O2/UBSan. Every operation/type combination is exercised on boundary Cartesian and full-width random operands. 847,360 comparison rows (183,424 per add/sub/mul; 297,088 shift) match independent arbitrary-precision and destination-projection model and three real native link variants. Original wrapping macro values are separately checked on 550,272 rows. Two cold deterministic object sets, forward/reverse link, external PLT32 calls to canonical wide high/low product, missing and wrong typed import, 210 no-write refusals, and six separately compiled semantic mutations (carry, signed bound, negative unsigned flag, shift width, sign extension, wrong same-name product) are verified.

Scope ordinary GCC/x86-64 numerical type instantiation values; no live Linux kernel or production use qualified.
