# Native HIA CRC-32 and CRC-32C

The three checked exports compute the raw CRC state for IEEE least-significant-bit-first CRC-32, IEEE most-significant-bit-first CRC-32, and Castagnoli CRC-32C. They accept a `u32` seed and a readable byte view and return a `u32`. The HIA implementation reads each byte once, performs eight polynomial steps and uses no lookup tables or writable global state.

The behavioral baseline is Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, including the complete generic functions in `lib/crc/crc32-main.c`, their table generator and the public CRC headers. Initial or final bitwise complements belong to the caller. A zero-length input returns the seed. Passing the result from one input segment as the next segment's seed computes the concatenated message.

## Implementation

LE and CRC-32C share a reflected update function with distinct polynomial constants. BE uses the normal polynomial and advances the high bit. Its left shift widens the 32-bit state to 64 bits before shifting, then explicitly wraps to 32 bits. This makes the intended 32-bit reduction independent of a value-overflow interpretation of checked shifts. Every load occurs only while the index is strictly below the view length. The index increments at most to the length and never wraps.

The entry points use the checked borrowed-view ABI described in [the contract](../compatibility/linux-crc32-abi.json). Read-only sharing and unaligned byte addresses are supported. The source has three public exports, two private helpers, no imports and no memory writes.

## Validation

Current status: **source and independent controller arithmetic complete; HIA compilation and native execution pending**.

The native fixture compares the fixed Linux table implementation with independent polynomial long division. It plans 49,065 export calls: 34,785 ordinary calls, 14,238 calls for incremental continuation, and 42 explicit zero-length null/inaccessible-pointer controls. Ordinary inputs cover 74 lengths through 4,097 bytes, four patterns, seven seeds, all 256 single-byte values and three placements. All legal inputs reside in a read-only allocation between inaccessible guard pages; the complete allocation is compared after every call.

For the ASCII bytes `123456789` with seed `0xffffffff`, the three raw results are `0x340bc6d9`, `0x0376e6e7` and `0x1cf96d7c`. Controller polynomial division independently confirms these constants. At page size 4,096, the planned complete-buffer comparisons cover 401,596,416 bytes.

[Source proof](linux-crc32-proof.md) · [Full baseline and arithmetic evidence](../validation/linux-crc32-source-8180/source-relation.json)
