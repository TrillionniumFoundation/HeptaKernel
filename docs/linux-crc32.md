# Native HIA CRC-32 and CRC-32C

The three checked exports compute the raw CRC state for IEEE least-significant-bit-first CRC-32, IEEE most-significant-bit-first CRC-32, and Castagnoli CRC-32C. They accept a `u32` seed and a readable byte view and return a `u32`. The HIA implementation reads each byte once, performs eight polynomial steps and uses no lookup tables or writable global state.

The behavioral baseline is Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, including the complete generic functions in `lib/crc/crc32-main.c`, their table generator and the public CRC headers. Initial or final bitwise complements belong to the caller. A zero-length input returns the seed. Passing the result from one input segment as the next segment's seed computes the concatenated message.

## Implementation

LE and CRC-32C share a reflected update function with distinct polynomial constants. BE uses the normal polynomial and advances the high bit. Its left shift widens the 32-bit state to 64 bits before shifting, then explicitly wraps to 32 bits. This makes the intended 32-bit reduction independent of a value-overflow interpretation of checked shifts. Every load occurs only while the index is strictly below the view length. The index increments at most to the length and never wraps.

The entry points use the checked borrowed-view ABI described in [the contract](../compatibility/linux-crc32-abi.json). Read-only sharing and unaligned byte addresses are supported. The source has three public exports, two private helpers, no imports and no memory writes.

## Validation

Current status: **two byte-identical original HIA compilations and one finite native observation passed**.

The native fixture compares the fixed Linux table implementation with independent polynomial long division. It completed 49,065 export calls: 34,785 ordinary calls, 14,238 calls for incremental continuation, and 42 explicit zero-length null/inaccessible-pointer controls. Ordinary inputs cover 74 lengths through 4,097 bytes, four patterns, seven seeds, all 256 single-byte values and three placements. All legal inputs reside in a read-only allocation between inaccessible guard pages; the complete allocation is compared after every call.

For the ASCII bytes `123456789` with seed `0xffffffff`, the three raw results are `0x340bc6d9`, `0x0376e6e7` and `0x1cf96d7c`. Controller polynomial division independently confirms these constants. The native run also matched those three raw results. At the observed page size 4,096, complete-buffer comparisons covered 401,596,416 bytes.

[Source proof](linux-crc32-proof.md) · [Full baseline and arithmetic evidence](../validation/linux-crc32-source-8180/source-relation.json)

## Original results and scope

The two original compiler invocations each exited 0 with empty stderr and produced the same complete 6,560-byte object, `10c698d1537477db66e40cae7cbe7c9128d14536`. One GCC14 build and one native invocation then exited 0 with empty stderr. Both command cleanups and the final cleanup reported closed ownership without signals or reaped leftovers. These calls were not repeated.

The saved native image is 26,904 bytes, `740ae66543441bdca0912c44006d1473a53d9b80`. A complete saved-byte comparison binds all three exports to one placement and verifies every byte of the original 4,735-byte HIA text and 992-byte metadata. The object has no imports or relocations; the native image has a nonexecutable stack. All 95 pre-existing physical inputs, including six host executable files and two helper sources, were reread unchanged.

The actual fixture covered 3,865 vectors, 7,119 split cases, 11,847 Linux reference calls, 18,966 independent polynomial evaluations and 5,607,711 input bytes. Forty-two zero-length null/inaccessible-pointer controls demonstrate the no-load branch only; they do not establish validity for a nonzero unbacked view.

The component evidence does not establish kernel caller integration, full kernel stack bounds, guest behavior, architecture acceleration or a hermetic host SDK. The source proof remains conditional on the documented HIA operations and compiler correctness; the finite execution corroborates it without exhausting every possible message.

[Original compile report](../validation/linux-crc32-native-8180/original/compile-01/report.json) · [Original native report](../validation/linux-crc32-native-8180/original/native-01/report.json) · [Original terminal](../validation/linux-crc32-native-8180/original/original-native-execution.json) · [Whole linked-byte review](../validation/linux-crc32-native-8180/original/native-saved-byte-review.json) · [Complete new-originals custody](../validation/linux-crc32-native-8180/native-originals/custody.json)
