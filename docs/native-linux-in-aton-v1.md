# Bounded HIA implementation of Linux in_aton

This module implements the legacy in_aton conversion from the complete net/core/utils.c at gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Its public declaration is retained from the matching include/linux/inet.h. The original source bytes remain unchanged.

## Interface

native_linux_in_aton_v1(source: readbuf) returns u64. The disjoint HIA profile passes the view as a pointer and a full 64-bit length. Its effects are read and trap; it has no mutable roots and performs no stores.

A successful bounded call returns the zero-extended 32-bit value that the original converter returns on the fixed little-endian host contract. The adapter returns 18446744073709551360 (-256 modulo 2^64) if the view exceeds INT64_MAX or a required source byte is unavailable. This value is outside the range of every admitted result.

The declared source is fully resident and stable. Concurrent mutation, MMIO and fault recovery are outside this interface.

## Conversion behavior

The original routine processes four groups. A dot or newline ends a group and advances the input position. A NUL ends the current group and leaves the position at that NUL while the remaining groups contribute zero. Empty groups contribute zero.

Every other byte participates in decimal arithmetic. Plain char is signed for this fixed contract: a high-bit byte is promoted as a negative value before subtracting ASCII zero. There is no digit validation, sign parser or special hexadecimal prefix. Each multiply and add wraps modulo 2^32.

The accumulated group value is ORed into the shifted address word in full. It is not reduced to an octet first. Values above 255 can affect preceding octets; overlapping bits combine with OR. Each group shift and the final address word remain 32 bits.

After four groups, the private helper reverses the four bytes. This is the numeric htonl result for the declared little-endian target. Actual C comparison must bind the original byteorder include closure before it can qualify that equivalence.

| Source bytes | Returned u64 on the declared target |
|---|---:|
| 1.2.3.4 followed by NUL | 0x04030201 |
| 1.2.3.4. with no NUL | 0x04030201 |
| 1 followed by NUL | 0x00000001 |
| 1.2 followed by NUL | 0x00000201 |
| Four dots | 0 |
| 0.256.2.3. | 0x03020001 |
| 0.0.0. followed by byte 0x80 and a dot | 0x50ffffff |
| 4294967296.0.0.1. | 0x01000000 |

## Bounds and termination

The complete view shape is checked before the first data access. Each scan byte has its own bounds check. A fourth separator completes the conversion immediately; the adapter does not require a further byte or a NUL in an unused suffix. An unterminated fourth group still requires a delimiter byte, so an exhausted view refuses.

The scan position increases only after a non-NUL byte. Each delimiter or NUL completes one of four groups. The byteorder helper executes four iterations. Maximum call depth is two, with no recursion. The source load count is at most source_length + 3 because a NUL may be read again for the remaining groups. These are source-level bounds; native stack measurement remains a later stage.

## Authored source and independent model

The author emits the complete HIA template, ABI description and fixed-source lock. Its typed control-flow, edge arity, operation and view-origin checks are unchanged from the retained reviewed string-token author. Each block includes at most 16 operations counting its terminator.

The independent model finds separator spans and evaluates each span as a polynomial modulo 2^32. It combines the four weighted contributions with bitwise OR and obtains the result from explicit big-endian bytes interpreted as little endian. It does not execute or import the HIA implementation.

The source campaign includes every byte value in every group, every prefix of a representative input, NUL and separator boundaries, long values, empty groups and signed-byte examples. It retains complete readonly access traces and a reused source object with explicit caller updates. Three declared incorrect implementations distinguish newline classification, premature octet truncation and unsigned plain-char behavior.

The interpreter is retained as a text fixture and its four generic components are checked for byte-identical derivation. Interpretation uses the HIA control flow; it is separate from the span/polynomial model.

## Qualification stages

Author and source interpretation are distinct from compiler execution and native qualification. Original-C compilation, actual host comparison, protected memory observations and saved-record verification require their own observed results. This source module does not change the default runtime or any whole-Linux completion gate.

Fixed original sources:

- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/net/core/utils.c
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/inet.h


## R2 checked-shift effect declaration repair

The first native-build attempt against the original 4,203-byte HIA source failed in the first disjoint subject compilation: the compiler exited with status 2 and empty stdout and stderr. No subject object, second subject compilation, core gate or target call completed in that attempt. Its original source, failed report and process receipts remain in the separate R1 workspace.

Read-only inspection of the fixed compiler contract identified a missing declaration in the private `in_aton_v1_byteorder` function. Both `int.shl.checked` and `int.shr.checked` require the `trap` effect. The compiler checks that effect before inspecting the shift operands, so the constant shift count of eight does not exempt these instructions. The statically inferred internal refusal is `fail(..., 65)`; only exit status 2 and the empty streams were observed in the failed compilation.

R2 changes that private function header from `effects()` to `effects(trap)`. The complete HIA is now 4,207 bytes, SHA256 `37ad5e8ae9f3232580e0bce4c0e7b748b010a0fcfc15f92239f04522d3f00704`. Every instruction, block, edge, numerical constant and memory access is unchanged. The public entry already declared `read,trap`, so its effect mask 10, readonly view argument, two physical words, return values and bounded-access behavior are unchanged. There are still two functions, fourteen blocks, sixty-one assignments and seventy-five instructions including terminators.

The four retained typed-parser functions remain byte-identical to the frozen donor. The author adds a separate `verify_checked_shift_effects` pass before typed parsing. It checks both checked-shift opcodes against the containing function's declared effects. The full fixed `tools/hia_selfhost_effects.py` is retained as an inert text fixture from Hepta commit `f33d8da316de8fdf27b504371f1a5310997ff548`. Only its two literal effect tables are parsed with Python AST; the retained module is not imported or executed. The source lock binds all original bytes and their Git identity.

A dedicated author refusal control removes the private `trap` declaration and verifies that the resulting complete HIA exactly reconstructs the original failed source SHA256 `c08fa35d4b07002e675f96bd85f50c93abef4c159a85096ec9aaf8cab5aec35a`. It invokes the new effect check directly and requires the specific missing-trap refusal at `in_aton_v1_byteorder/byte/v6/int.shl.checked`, instead of accepting a generic template mismatch as evidence. The three existing numerical wrong variants and their witnesses are unchanged apart from the same private effect-header correction.

This R2 source-preparation stage performs byte comparisons, JSON identity updates and Python AST inspection only. It does not execute the author checks, independent model, HIA source interpreter, compiler, C reference or native targets. Those R2 qualifications remain pending separate review and actual execution; the previous source campaign and failed native build remain historical results for their original input identities. The default runtime and whole-Linux acceptance status remain unchanged.

Fixed compiler effect source:

- https://github.com/TrillionniumFoundation/Hepta/blob/f33d8da316de8fdf27b504371f1a5310997ff548/tools/hia_selfhost_effects.py
