# Linux overflow.h pure integer result-and-flag values

The full original Linux v7.3.4 include/linux/overflow.h is content/blob locked at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. This ordinary numerical candidate only covers homogeneous u64/i64 check_add_overflow, check_sub_overflow, check_mul_overflow and check_shl_overflow (signed i64 shift counts), corresponding wrapping result expressions, and LP64 scalar size_add/size_sub/size_mul saturation. It does not implement, test or invoke real range/address, structure sizing, memory allocation, device or privilege operations.

The original checked add/sub/mul macros store the attempted wrapped result even when flag=true. Thus the adapter returns both numerical attempted result bits and overflow flag rather than treating arithmetic overflow itself as a transport failure. Signed add/sub flag uses order reversal relative to the sign of the second operand; signed multiplication computes exact unsigned magnitude limbs through actual canonical wide-product imports, then bounds sign-appropriate magnitude by LONG_MAX or 2^63. Unsigned multiplication flags a nonzero high limb. Original check_shl intentionally sets the effective shift to zero when count is negative or >= destination width; the attempted output remains input bits while flag=true. Signed negative source/result also flags, and reverse shift detects otherwise-lost bits. Signed result encoding follows original ordinary GCC integer conversion.

The original scalar size functions saturate to SIZE_MAX on overflow. size_sub additionally propagates any SIZE_MAX input as forced sentinel even for mathematically representable subtraction. The separate projected flag distinguishes exact SIZE_MAX addition (not overflow) from saturation. No actual sizes are used for allocation or address behavior. Invalid wire selector/length leaves output untouched.

Reproduce with ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_integer_overflow_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

Exact original checked/wrapping macro bodies and scalar saturation functions are compiled GCC O0/O2/UBSan. 444,979 original checked-result/flag rows across eleven modes, including 266,886 wrapping-value checks, agree with independent Python integer arithmetic, actual direct HIA flag symbols and three linked ordinary adapters. Two cold sets of product/provider/adapter agree; sixteen genuine external PLT32 relocations span both layers, missing/typed mismatch controls and five compiled semantic mutations are detected, and 195 malformed no-write calls preserve input/output canaries. Original invalid-shift attempted result and flag, signed MAX+1 wrap and size-sub sentinel witnesses are retained.

Scope ordinary numeric flags/results; no mixed-width/type builtin qualification, kernel production integration or live device/privilege behavior is claimed.
