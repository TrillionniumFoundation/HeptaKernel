# CRC source semantics and invariants

## Exact one-byte transformation

Treat each 32-bit state and each byte as vectors over GF(2). The HIA reflected update first XORs the byte into the low state bits. Each of its eight steps shifts right and conditionally XORs the reflected polynomial. The condition is a single bit; `0 - bit` in wrapping u32 arithmetic produces either zero or all ones, so the AND with the polynomial implements that conditional XOR exactly.

The MSB update XORs the byte at bit positions 24 through 31, shifts the state left and uses the previous high bit as feedback. Its widened shift followed by explicit wrapping cast preserves the low 32 bits. The normal IEEE polynomial is `0x04c11db7`; the reflected IEEE and Castagnoli polynomials are `0xedb88320` and `0x82f63b78`.

The independent oracle divides the 40-bit polynomial `state * x^8 + byte * x^32` by the monic degree-32 polynomial. Reflection converts the LE state and byte to this MSB convention and reverses the output. The highest possible dividend bit is 39, so unsigned 64-bit arithmetic suffices for every intermediate.

Both one-byte maps are linear: shifts, fixed polynomial feedback and XOR are GF(2)-linear operations. The controller checks zero plus all 32 state basis vectors and all eight byte basis vectors for each variant, 123 checks in total. Equality on these bases establishes equality for all one-byte inputs under those operations. Another 5,376 one-byte checks cover every byte under the seven fixture seeds. Induction over bytes gives the same raw state for every finite valid byte sequence. This is source-level arithmetic reasoning, conditional on the HIA operation contract and compiler correctness; it is not a report of machine-code execution.

## Reads, termination and continuation

The outer loop invariant is: `0 <= index <= length`, and the state equals the CRC of the prefix ending at `index`. A byte is loaded only after `index < length`. Because that guard implies `index <= SIZE_MAX - 1`, incrementing by one cannot wrap. The inner counter begins at eight, decreases only when positive and reaches zero after exactly eight updates. The outer index then increases by one. Zero length returns immediately without loading through the pointer.

The implementation performs no writes or hidden initialization. A stable readable view is therefore sufficient; no exclusive mutable view is required. Reusing the final state for a second view is identical to continuing the first loop, which establishes the incremental property.

## Linux reference binding and finite test plan

The fixture includes the complete three Linux generic table functions and four original table-generation functions. Standard u32/u8 aliases and three exact macro values bind their compilation environment. The baseline public header defines seed, raw-result and bit-order semantics. The generic route is the specified reference profile; CPU acceleration and runtime feature dispatch are separate integration work.

The fixture also checks whole 64-bit return carriers against u32 expectations, all read-only surrounding bytes, leading/trailing guard placement, unaligned input, intermediate continuation states, all split points through length 32, five boundary/interior splits for larger selected messages, and explicit zero-length inaccessible pointers. Every original input group remains visible in the planned counts. No finite success is used to mark full Linux functionality complete.

## Observed native corroboration

The frozen source subsequently compiled twice with the original 58c compiler into identical 6,560-byte objects. The unchanged final fixture then ran once: 49,065 export calls, 3,865 vectors, 7,119 incremental splits, 11,847 Linux reference calls and 18,966 polynomial evaluations passed. Whole readable-allocation comparisons covered 401,596,416 bytes at page size 4,096. The explicit zero controls remained separate from valid backed views.

The native image's complete 4,735-byte HIA text and 992-byte metadata were compared with the original object, with zero relocations and all three export placements checked. Raw reports, streams, terminal and the full 19-member new-originals archive are retained under [the evidence directory](../validation/linux-crc32-native-8180/). The exact evidence identities are in [the ABI contract](../compatibility/linux-crc32-abi.json). This finite machine-code observation does not change the scope or conditional nature of the source argument above.
