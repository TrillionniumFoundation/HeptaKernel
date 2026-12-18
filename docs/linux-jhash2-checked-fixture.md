# Checked jhash2 finite fixture

This frozen C source and authored expectation are not a native result. They bind HIA918bfba6, Linux referencebfb91299 and the source ABIc8e19da3 without editing them.

## Independent arithmetic

The corpus combines45 word counts,8 seeds and7 input recipes:2520 case rows. Some rows intentionally repeat numeric inputs, particularly at zero; this is not a unique-domain cardinality. Counts cover0..16, three-word transitions, powers of2 and neighbors, and inputs through1023 words. Seeds include the zero-length values yielding valid hash0 andUINT32_MAX.

Patterns are zero, ones, indices, alternating words, walking bits, golden-product XOR and indexed xorshift. The C fixture separately spells the frozen input recipe. Every CASE line includes a64-bit FNV fingerprint of all numeric input words encoded little-endian, as well as the expected hash.

The authored JavaScript method uses normalized u32 arithmetic. The C oracle uses one-bit full-adders, full-subtractors, XOR bits and a32-bit rotation permutation. It never calls the HIA implementation or the original rol32/mix/final macros. Both express the same specified lane schedule; the independent aspect is their arithmetic representation and separately written code. The external reviewer's independent oracle was not read by the author.

At bit i, the full-adder preserves the low-i-bit sum plus outgoing carry; discarding the32nd carry gives modulo2^32 addition. The subtractor preserves the corresponding difference and borrow. Its final borrow is discarded. XOR selects each bit independently, and rotation maps bit i to(i+k)mod32. All lanes stay normalized at each operation. Original Linux jhash2 runs on a real typed/aligned u32 array. Byte views are initialized separately; there is no unaligned u32 pointer cast. Width and endian checks fix GNU11/x86-64/little-endian/LP64.

## Memory and return checks

Each normal row produces6 backed calls:3 layouts times exact4*n or extra17-byte extents. Layouts are aligned start, offset13, and exact end against a protected page. Every successful call compares the full u64, including the high half. Positive rows add9 backed short calls:3 layouts times0,4*n-1 and floor(4*n/2). An additional336 calls combine8 huge lengths,2 seeds,3 layouts and7 small backed extents. Widening the resource count is therefore checked at0x40000000,0x80000000 andUINT32_MAX.

All37632 backed calls use read-only source mappings during execution and compare the whole8192-byte capacity afterwards:308281344 compared bytes in total. This is cumulative test work, not resident memory. The maximum normal valid input is4092 bytes. No17GB valid input is materialized or claimed tested.

The48 remaining calls are separately labeled raw FFI no-backing probes:24 zero-count and24 short branches at inaccessible pointers. These invented views are outside the legal readbuf domain. Any later success demonstrates only observed no-access branch behavior, not valid backing or arbitrary invalid-pointer safety.

## Counters and controls

Eight controls distinguish final-on-zero, premature three-word mixing, n versus4*n initialization, ignored seed, reversed word byte order, omitted final, corrupted high return bits, and32-bit resource-extent truncation. The first six retain explicit correct/wrong values; the last two distinguish full-return and widened-extent predicates. No mutated HIA object is run.

Normal vectors make2520 Linux reference calls and2520 bit-oracle calls. The controls add8 original-reference calls, so the total is2528. The summary reference_words field counts only the292040 words in normal vectors; control references read20 more. Per reference pass, normal inputs use95704 mix groups and2464 positive finals. The planned HIA total is37680 including48 raw FFI probes.

## Exact output and current evidence

Expected stdout is126680 bytes:2520 complete CASE lines followed by one JSON summary, fingerprint421df80eeb91700c. The future observer must first compare the entire byte stream and then parse only the final JSON line. Summary-only comparison is insufficient.

One author JavaScript arithmetic call and one source-text/data check have completed. The latter reconstructs every output line from the actual C printf literals, verifies all four C initializer arrays and the full count equations. Neither executes C/HIA/GCC/native/guest code. ROOT's separate double-compile report is preserved independently. Actual C/native qualification and kernel integration remain absent.
