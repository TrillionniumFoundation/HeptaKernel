# HIA Ethernet CRC composition argument

## Definitions and typed calls

At fixed Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, the two macros are `bitrev32(crc32_le(~0,data,length))` and `crc32_le(~0,data,length)`. Converting `~0` to the original u32 parameter yields `0xffffffff`, exactly the HIA constant.

A readbuf expands to pointer and byte length under the existing borrowed-view ABI. The CRC import accepts u32/readbuf, returns u32, and declares read/trap effects. Its result enters the bit-reversal import without narrowing or sign extension. That import accepts u32, returns u32 and declares trap. Both exported wrappers declare read/trap, covering both callees. There are three external call sites in two blocks, no local memory operations and no global state.

Assume the symbols bind the specified HIA providers, the compiler implements the typed calling convention, and the input is a valid stable readable view. Substituting the CRC provider's result into the first wrapper's bit-reversal call gives the first Linux macro by definition. Directly returning the CRC result gives the second macro. Neither wrapper applies a final complement, serialization or additional seed update.

## Memory and termination

The CRC provider's index advances only while below the finite view length, and each step reads one byte. The bit-reversal provider uses a fixed sequence of masked shifts. Both wrappers therefore terminate under the provider contracts. With length zero the CRC returns the all-one seed without loading the view; bit reversal preserves that value. Null/inaccessible pointer controls are confined to this no-load case. This does not admit invalid nonempty backing.

## Arithmetic oracle

The reflected CRC byte step is a linear map over 32 state bits and eight byte bits. The source-data check compares table recurrence and normal polynomial division on zero and every one of the 40 independent basis inputs. Equality extends to every state/byte pair by linearity and to all finite messages by induction.

Bit-reversal mask stages permute positions. Exchanging groups of widths 1, 2, 4, 8 and 16 maps index i to 31-i; zero and all 32 basis positions are separately checked. Each left-shifted operand is masked, so it remains within u32.

The independent C oracle starts from the all-one state, reverses each input byte, and divides in the normal orientation. Its final remainder gives the first macro and its bit reversal gives the second. The unsigned 64-bit dividend has degree at most 39. The complete original unsigned constant macro is the C reference; no signed-left-shift reference assumption is needed.

## Evidence boundary

This argument is conditional on provider semantics, typed linking and compiler correctness. Source arithmetic does not execute the HIA candidate. Actual compilation, all multi-object relocation/metadata checks and the finite native campaign remain required. Target-kernel callers, NIC hardware and full Linux networking require their own acceptance.
