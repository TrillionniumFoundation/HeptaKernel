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

## Frozen finite fixture

The [C fixture](../tests/linux_hash_integer_native.c) now freezes 479,625
planned HIA returns: 196,728 raw32, 136,296 checked32 and 146,601 checked64.
Its [corpus](../validation/linux-hash-integer-source-8180/finite-corpus.json)
fixes all arrays, input order, random seed and fingerprint rule. Four groups
contain 3,081, 262,144, 15,744 and 198,656 calls: boundary values across all
valid widths and selected invalid widths, 16-bit input enumeration,
single-bit neighbours and a deterministic 64-bit random sequence.

For each future HIA return the fixture compares the complete value with the
retained Linux reference and an independent base-65536 product-limb oracle.
The oracle selects at most 32 individual result bits after the specified
shift. It uses 16-by-16 multiplication and carries below 2^34, with no
64-by-64 product. The 476,728 raw or valid-width cases are counted separately
from 2,897 invalid-width adapter cases; an undefined upstream C shift is
never invoked.

The raw HIA export retains its logical `u32 -> u32` ABI. For the fixed
x86-64 fixture, a separate GNU asm-label observer declares a `uint64_t`
machine return for the same symbol. It captures every RAX bit before the
comparison and fingerprint; the ordinary u32 declaration remains present.
This extra machine-register observation prevents C return narrowing from
hiding dirty high bits. Both checked exports already use uint64_t returns.
The original fixture declaration and the two exact changes are preserved
in the fixture history and correction relation; no candidate was executed
to make this correction.

There are 72,606 valid hash64 cases at widths above 32, including 70,232
whose u32 return discards nonzero high bits. The first mismatch records the
group, ordinal, kind, full input, bit count and all three complete results.
A fingerprint is accumulated from the actual HIA return for every future
case. All group fingerprints, counters and the random generator terminal
state are required before the 360-byte expected stdout is printed.

Five fixed negative controls reject a wrong factor, using the bit count as
the shift, narrowing hash64 before shifting, omitting its final u32 return,
and aliasing the invalid status with zero. They call no HIA entry and use
only defined C shifts. They are separate from the 479,625 planned HIA
returns. A source-data check also confirms all literal input arrays and
the complete expected stdout formatting without executing the C fixture.

The frozen limb model and ROOT's independent BigInt model have only run as
pure data calculations. They agree on all planned counts and four cumulative
fingerprints, ending at `5436f0118631dc59`; the generator ends at
`5e3e9dd33e9f3031`. Those values are mathematical expectations, not observed
HIA or C returns. GNU11 compilation, native execution and actual object
metadata remain pending. The original source checkpoint and bounded
two-compile request remain immutable historical inputs. Full Linux
acceptance is **HOLD**.
