# Linux generic integer hashing

**Source only:** this component has not been compiled or executed. It follows
the complete pinned [Linux hash.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/hash.h),
blob `38edaa08f862938ec8418d7930457fc2e10ebba2`, 2,998 bytes.
The [ABI](../compatibility/linux-hash-integer-abi.json) specifies three
ordinary scalar exports. Architecture overrides, pointer helpers and the
ILP32 hash64 branch are outside this component.

| Export | Input | Output | Effects |
| --- | --- | --- | --- |
| `native_linux_hash_32_mix` | u32 value | u32 | none |
| `native_linux_hash_32_checked` | u32 value, u32 bits | u64 | trap |
| `native_linux_hash_64_generic_checked` | u64 value, u32 bits | u64 | trap |

The raw export returns `(value * 0x61C88647) mod 2^32`. Checked32 accepts
all bit widths 1..32, selects the high requested bits of that wrapped product
and zero-extends the u32 result to u64.

Checked64 accepts all bit widths 1..64. It multiplies by
`0x61C8864680B583EB` modulo 2^64, shifts right by `64-bits`, narrows the
result to u32 and then zero-extends to u64. The last narrowing is mandatory:
the pinned Linux generic function returns **u32**, even at widths 33..64.
At width 64 the result is the low 32 product bits; at width 32 it is the high 32
product bits. Narrowing before the shift changes the function.

Both checked exports return exactly `0x0000000100000000` when bits is zero
or above their respective maximum. Every successful result is at most
`0x00000000ffffffff`, so the status cannot alias success. This is an
adapter convention. The upstream C functions do not define a safe result
for out-of-range shifts; the reference adapters guard before calling them.

## Source argument

Zero is rejected before the unsigned upper-bound check. Only the accepted
calculation block contains a checked shift. Consequently subtraction gives
a count in 0..31 or 0..63 without wrapping, and every accepted shift is defined.
The trap mask records the checked operation's static effect class; it does
not mean an invalid public bits value reaches a trap. Emitted code is still
unobserved.

For width W, multiplier C and accepted bits B, the shifted value is
`floor(((value*C) mod 2^W) / 2^(W-B))`. Unsigned C multiplication and
HIA `int.mul.wrap` both implement that low-word product. For W=64 the
original u32 return adds a final modulo 2^32; HIA has explicit u64-to-u32
and u32-to-u64 casts in that order. Both constants are exact, including the
full decimal u64 literal `7046029254386353131`.

The HIA contains three functions, nine blocks and 26 typed operations.
Control flow is acyclic. There are no buffers, pointers, memory accesses,
allocations, mutable globals, imports or external calls. This is source
reasoning against the established typed operation semantics, not a compiler
or native qualification.

## Reference and metadata

The reference header keeps the complete three selected original function
bodies byte for byte. Macro aliases isolate their names. Fixed-width typedefs,
LP64 static assertions and `BITS_PER_LONG=64` provide the intended host
context. The full hash64 body retains its inactive ILP32 branch without
claiming to validate that branch. The
[reference relation](../validation/linux-hash-integer-source-8180/reference-source-relation.json)
records the exact extracted bodies, prefix, suffix and aliases.

The expected metadata has three export records in source order:
`[3]->3/effects0`, `[3,3]->1/effects8`, and
`[1,3]->1/effects8`, all with contract 1 and call_sites 0.
The HIALVW01 layout is 32 header bytes plus three 320-byte records, totaling
992 bytes. A record has five u64 header fields, sixteen u64 parameter slots,
a 128-byte name and three u64 tail fields. Absolute name offsets are 200,
520 and 840. The complete expectation was independently reconstructed using
the established canonical layout. It is data predicted from source, not a
compiler-emitted section. No actual object or text hash is asserted.

A separate finite fixture is being prepared. It will compare the retained
Linux bodies with independent base-65536 product limbs and bit-window
selection, including every valid width, zero and excessive widths, 16-bit
input enumeration, single-bit neighbours and a fixed random sequence.
No candidate has run. The checked status convention, finite observations
and original native scope will remain separate. Full Linux acceptance is
**HOLD**.
