# Synthetic copied LDM relative offset arithmetic

Standalone ordinary HIA machine-code candidate for the pinned local
`ldm_relative` numeric function over synthetic bytes. No full parser,
LDM database, partition operation, disk, or production kernel is used.

ABI: 96-byte input: four u64 little-endian fields (logical length 0..64,
zero-extended signed 32-bit base bits, zero-extended signed 32-bit
offset bits, Boolean synthetic presence), followed by a 64-byte synthetic
payload. 16-byte output is zero-extended original signed-int result bits
and u64 diagnostic call count. The reported diagnostic is a numeric
observation, not real logging. Original -1 is represented as 0xffffffff;
adapter -22 is a separate u64 status with no write.

The independent precondition explicitly refuses initial signed addition
overflow, negative index and logical one-past access on paths that would
read a marker, and final signed addition overflow on paths that reach
that expression. Neither the verifier nor the native candidate executes
the original out-of-range read. A null-observation, negative offset,
or signed base above the logical length still preserves original early
error precedence and individual diagnostic count, including multiple
diagnostics. The original relative result is offset + marker + 1,
not the absolute byte index. Valid marker extent uses strict inequality.
Wrong widths/profile/shape also refuse without modifying the output.

The exact original C body is retained and invoked only on its defined
domain with actual synthetic logical-length storage, using O0/O2/UBSan.
An independent signed-integer model distinguishes each undefined domain
and the two real native cold builds enforce no writes for these cases.
Five compiled semantic mutants and exact signed-limit boundaries are
checked; no actual partition content is used.

    python tests/test_linux_blk_ldm_relative_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

This is a copied scalar observation and safe ordinary adapter, not a
new complete parser or whole-Linux replacement.
