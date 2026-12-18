# Linux scalar bit reversal

This component provides three directly callable HIA exports at the fixed Linux revision `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:

| HIA export | Input and result | Result |
| --- | --- | --- |
| `native_linux_bitrev8` | `u32 -> u32` | Reverse the low 8 input bits, zero-extend |
| `native_linux_bitrev16` | `u32 -> u32` | Reverse the low 16 input bits, zero-extend |
| `native_linux_bitrev32` | `u32 -> u32` | Reverse all 32 input bits |

All three have `effects(trap)` (encoding 8), contract 1, and the `link-views.v1` profile. There are no imports, buffer accesses or external calls. The fixed shift counts and masked left operands are safe for every u32 input. The declared effect does not imply a trap is expected for any admitted value.

The 8-bit and 16-bit entries deliberately use a widened u32 calling interface. Linux's public macros first convert their argument to u8 or u16; this component performs the same low-bit narrowing explicitly. It does not claim to export the original C u8/u16 ABI. The native fixture observes the entire 64-bit return carrier and requires zero extension of the u32 result.

## Upstream and existing-component scope

The complete fixed Linux [`include/linux/bitrev.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/bitrev.h), [`include/asm-generic/bitops/__bitrev.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitops/__bitrev.h) and [`lib/bitrev.c`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/bitrev.c) are retained under the source validation inputs. The header also declares bitrev8x4; that separate operation is not added here. It does not declare bitrev64, so this component does not invent a 64-bit public interface.

At repository checkpoint `23484758d46d0f93d67ddd683671b5368d7049fd`, complete non-truncated src, compatibility, docs and tests path inventories and the complete README found no corresponding published bitreverse or ether_crc component. Relevant swab, hweight and CRC sources were read separately: byte swapping, population counts and CRC recurrence do not supply these three scalar exports. This is an exact path/selected-source inventory, not a claim that every unrelated HIA body was searched.

Linux's fixed `include/linux/crc32.h` expresses ether_crc using bitrev32 and crc32_le. ROOT is preparing that independent composition. This component supplies only the three scalar exports and does not qualify a network or kernel caller.

## Reference and C arithmetic

The reference header contains ten exact upstream fragments: the complete 256-byte reversal table, the complete generic 8/16 functions, their two aliases, three constant macros and two public 8/16 macros. Every fragment, including declaration, whitespace and body, is tied to its complete original file in the source relation.

The original generic 32-bit function is preserved as source data, but is absent from the executable reference header. Its u16 result is promoted to signed int before a left shift by 16, which is not a sound portable C11 all-input oracle. The fixture instead calls the original complete `__constant_bitrev32` macro for every dynamic 32-bit value; that macro uses u32 throughout. It is not altered and does not require its argument to be compile-time constant. No generic32 native reference evaluation was performed.

GNU statement-expression syntax is required by the original macros. Fixed-width aliases and C static assertions establish 8-bit bytes, 32-bit unsigned int and LP64. The HIA permutation is scalar and independent of byte order.

## Actual finite validation

The C fixture compares each primary result with an independent bit-position oracle and exact original Linux reference arithmetic, then calls the HIA entry again to check involution. The entire return carrier is compared on both calls.

- All 256 low-byte values and all 65,536 low-halfword values are covered.
- Seven upper-bit patterns accompany every low byte; four upper-halfword patterns accompany every low halfword.
- The 32-bit suite has 112 explicit/per-bit boundary cases and 65,536 fixed xorshift values.
- Eighteen literal macro cases check the selected original constant/public paths without another HIA invocation.

This gives 395,376 primary cases and 790,752 actual HIA entries. It also gives 395,394 bit-position oracle evaluations over 7,360,336 bit positions and 1,054,850 original-reference evaluations. Repeated boundary values are intentional; these are invocation counts, not a claim of that many distinct inputs.

The authored arithmetic data check has actually compared the grouped permutation and original table data over those finite primary inputs, checked 99 zero/single-bit linear basis cases and distinguished four deliberately wrong equations. It did not compile or execute the HIA or the C fixture.

## Actual evidence and qualification boundary

The fixed HIA source compiled twice with the unchanged qualified original compiler. Both invocations returned exit 0 and empty stderr; their complete 4,456-byte objects are identical. The compiler result is preserved in [the original compile report](../validation/linux-bitrev-original-compile-8180/report.json) and its complete 47-member archive, with the unchanged original qualification inputs explicitly referenced.

The authorized GNU11 native method then performed exactly one GCC build and one native invocation. Both returned exit 0 and empty stderr. The [original native report](../validation/linux-bitrev-native-8180/report.json) records all 790,752 HIA entries, 395,394 independent position-oracle evaluations and 1,054,850 original-reference evaluations. The exact full stdout equals the previously frozen expected 309 bytes. Original owned-child cleanup reports are closed with no signals or adopted children reaped on the successful path. The original terminal is retained without replay.

The [saved-byte result](../validation/linux-bitrev-native-8180/linked-byte-review.json) compares every one of the original 2,625 HIA text bytes and all 992 metadata bytes to their actual native ELF placement. All three export spans share that placement, the object has no relocations, and the linked image has a nonexecutable stack. No post-link compiler or ELF instruction was invoked for this check.

The [complete delta custody](../validation/linux-bitrev-native-8180/custody.json) preserves all 19 new members with original modes, CRC/TAR headers and complete byte identities. It rechecks the complete 114-file preflight inventory, all 45 prior task originals, all 49 original qualification files and the six host executables plus two helpers. The old compile and qualification archives are referenced rather than copied. Final recorded physical storage is 58,518,731 bytes; including the 256,000-byte inflated TAR charge gives 58,774,731 bytes under the unchanged 128 MiB cap.

These results qualify this finite scalar component and its exact saved linked bytes. They do not establish an arbitrary caller's stack bound, architecture override, full host-library closure, guest execution or whole-kernel Linux acceptance. The three HIA exports and their public narrowing contracts are unchanged by these documentation updates.
