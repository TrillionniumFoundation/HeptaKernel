# Typed copied byte allowance guard through canonical arithmetic

This is an ordinary direct variant of the previously qualified copied
`calculate_bytes_allowed`. No actual throttling, rate, timer, queue or
device is accessed. The historical standalone guard source, original
source-lock, native object and receipt are unchanged.

The existing 24-byte little-endian input and 8-byte output ABI,
positive-domain and four HZ profile constraints, original conservative
guard and no-write adapter error are preserved. The local logarithm
loop is replaced by two real typed fallback log2 calls and one
constant-domain log2 call to the exact independently qualified generic
math provider. The positive HZ value reproduces the original constant
floor log. The fourth direct relocation is the existing exact wide
division provider; the guard still prevents a nonrepresentable original
x86 quotient. The bit-scan provider supplies two actual dependent
relocations to the log2 provider.

Three external sources are each fixed to exact remote commit/blob
and source/object SHA-256:

* math log2 #442 `dda5b0f47e9d3f5f708390276fc1b3f302db1db3`,
  blob `112f77de9e62c2da859ce146899e3e5fb95bc6e8`;
* bit-scan #434 `9f21a045f7edf197d29d37674004d01aa7546d84`,
  blob `f64c03a973f19778d7dfe33166de4872fdf054fc`;
* wide arithmetic #442 `87640520ff92fc8827a828fca032a6a9b5aaa3cd`,
  blob `581035503b3454b8cbb5fce7a286adecbe9e0261`.

The four exact ELF objects link in both orders. The unchanged 154,884
historical rows agree with original C O0/O2/UBSan at all four HZ profiles,
independent model, previous native caller and both new native links;
historical transcript hash is byte-identical. Missing any provider,
typed mismatch, three compiled same-symbol wrong provider witnesses,
retained conservative-guard bypass for wrong wide computation and
shape/domain no-write controls are verified.

    python tests/test_linux_blk_byte_allowance_direct_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --log-provider /path/to/linux_log2_values_scalar_v1.hepta --bit-provider /path/to/linux_bit_scan_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --build /path/to/build

This is ordinary copied arithmetic only, not real throttling,
production integration or whole Linux completion.
