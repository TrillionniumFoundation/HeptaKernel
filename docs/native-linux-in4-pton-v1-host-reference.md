# Fixed original-C reference for bounded Linux IPv4 parsing

## Preparation and fixed sources

This independent source snapshot prepares a real-C reference for native_linux_in4_pton_v1. It copies all 15 frozen IPv4 source files from HeptaKernel commit 1eb1c6783de4d11e9b36ad4ed654dc8b4b861f20, including the final source-stage document, without changing their bytes. The input inventory is 7,166 bytes with SHA256 ca2401bea459c0f9ceed181ea80d35138fdc08707b13c53cd68a5cbeacd31cb9; its 15 source files total 205,714 bytes. This directory has no .git and is not a clone.

The six complete upstream files remain fixed at gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Five complete original functions and one complete macro block are included without edits, function renaming, body substitutions or libc replacements:

| Parent | Exact function or block | Byte offset | Bytes |
|---|---|---:|---:|
| net/core/utils.c | IN6PTON classification macro block | 1543 | 445 |
| net/core/utils.c | xdigit2bin | 1989 | 368 |
| net/core/utils.c | in4_pton | 2885 | 860 |
| lib/hexdump.c | hex_to_bin | 1653 | 226 |
| lib/string.c | strlen | 8748 | 117 |
| lib/string.c | memcpy | 13170 | 150 |

Each extraction includes its exact signature and final newline. The ten classification macros retain their original values and comments. Four exact declaration lines from include/linux/inet.h, include/linux/hex.h and include/linux/string.h appear in explicit small header shims. The complete parents and public headers remain evidence; whole kernel translation units and headers are not compiled. The original inet4_pton consumer remains read-only context and is not called.

The source-stage HIA campaign and independent review have already completed elsewhere. This preparation does not rerun their author, model, interpreter or observations. Its public check validates bytes, declarations, dependency layout and source contracts only. C compilation, target calls, target-library loads and guest execution remain zero for this stage.

## ABI and actual observations

| Export | Physical arguments in order | Return |
|---|---|---|
| reference_linux_in4_pton_v1 | source, source_length, result, result_length, raw_srclen, raw_delimiter | Actual original int status as u64, or bounded refusal |
| reference_linux_in4_pton_observations_v1 | None | Low 32 bits: actual top-level original entries; high 32 bits: fixed zero |

The six-word reference interface matches logical types [6, 7, 1, 1] and the HIA effects value 14. Source and result must be physically disjoint. The complete admitted source is resident and stable; result is an exclusive resident view of exactly 12 bytes. No concurrent observation, MMIO, fault-recovery equivalence or thread safety is claimed.

Every wrapper resets a volatile u32 counter. It increments immediately before calling the unchanged original in4_pton, and a serial getter must immediately follow that wrapper. Both ordinary success and ordinary parse failure count as one original entry. Shape, canonical-integer and missing-required-read refusals count as zero. There is no WARN counter.

The wrapper passes the actual result address directly as the original dst. It never synthesizes destination octets or restores them conditionally from a model. The original return status and actual end pointer are observed independently of the admission decision.

| Outcome | Result bytes 0–3 | Result bytes 4–11 |
|---|---|---|
| Original status 1 | Actual original memcpy of the four octets | Actual original end, converted to little-endian offset |
| Original status 0 | Actual original destination state, normally unchanged | Actual original end, converted to little-endian offset |
| Adapter refusal 18446744073709551360 | No result access or store | No result access or store |

The reference does not force a failing original to preserve destination bytes. If the original or its compiled execution changed them, the actual complete result root would expose that change.

## Scalar, shape and required-read admission

All shape and scalar checks happen before data reads. The source extent is 0 through INT32_MAX; result length is exactly 12. Both raw scalars must be canonical sign extensions of int32: [0, 2147483647] or [18446744071562067968, 18446744073709551615]. The full u64 arguments remain available to the harness.

Conversion occurs only after that check. A nonnegative value is then safely cast to int. A negative encoding is converted using -1 - (int)(UINT64_MAX - raw); the cast operand is at most INT32_MAX, and every signed intermediate fits. The wrapper does not use an out-of-range u64-to-int cast or silently project arbitrary values to low 32 bits.

For every negative srclen, admission scans to the first source NUL with a bound check before each read. An unavailable NUL refuses without touching result, including when a colon earlier in the view would have stopped the later parser. Once admitted, the original receives the unchanged negative int and executes its real strlen. The original strlen result fits int because a resident NUL under this extent limit is at most INT32_MAX - 1.

For nonnegative srclen, count exhaustion supplies a virtual NUL. The requested count may exceed the source view when an earlier byte completes the original decision. An unused suffix needs no NUL. A missing byte that the original would require refuses before any result access.

The small availability scan does not compute the returned status, end offset or output address. NUL, exact signed-char delimiter matches, colon, invalid bytes, overflow and a fourth dot each complete an original decision and therefore admit it, whether that decision succeeds or fails. Decimal scans track only value, digit presence and completed groups to determine when another source byte is necessary. Accepted values are at most 255, so its next unsigned intermediate is at most 2559.

This read schedule agrees with the original tagged accumulator under the fixed wrapping-int contract: after a digit its high tag is odd and cannot be zero, even through arbitrarily long leading zeroes. Therefore the original empty-group test is represented by digit presence for admission. The original C still runs its unchanged signed tagged arithmetic.

Delimiter comparison uses signed plain-char promotion, not a low-eight-bit selector. Source byte 0xfe matches delimiter -2 and does not match positive 254. Explicit delimiter matching precedes the meaning of a digit, dot or hexadecimal letter. The availability scan may admit both an accepted terminator and an ordinary invalid-byte failure because either has all needed source bytes.

## End pointer and packet publication

The first result read follows all required-source-read admission. The wrapper reads all eight prior end-offset bytes using byte accesses, so an unaligned result is supported. It initializes an aligned local const char pointer from the unsigned sum of the source address and those bits.

That initial pointer is only an opaque address representation. It is never dereferenced, used in a pointer comparison, or subtracted as a C pointer. It lets an unexpected failure of the original to assign *end remain visible as the previous relative bits, instead of manufacturing a successful-looking end value.

The original receives the address of that local pointer. After the actual call, the wrapper converts the actual local pointer to an unsigned 64-bit address integer, subtracts the source address integer modulo 2^64, and writes all eight offset bytes. This publication is unconditional after original success or original failure. The wrapper does not select an end offset from admission, expected output or return status.

The fixed host implementation must support LP64, 64-bit pointer/integer address representation and the ordinary flat unsigned pointer-integer conversion used here, including opaque noncanonical initial bit patterns that are never dereferenced. Width and scalar conversion assertions appear in the source; width assertions alone do not prove pointer representation. This is an explicit implementation assumption for later host qualification, not a claim about every C implementation. Unsigned address subtraction also handles an unused zero-length source without undefined subtraction between null C pointers.

## C configuration and dependency plan

The fixed recipe uses GNU11 with -fsigned-char, -fno-strict-overflow and -fwrapv. It requires eight-bit bytes, 32-bit int, 64-bit long/pointers/size_t and two's-complement scalar conversions. Static assertions enforce those widths and conversions when a later C compilation actually occurs. No static assertion has been compiled in this source-only stage.

The original signed w multiplication and addition use the specified wrapping interpretation. Plain char remains signed in xdigit2bin; its subsequent hex_to_bin parameter remains the original unsigned char. No macro renames either function or changes its types.

Exactly 12 compiler inputs are planned:

- oracle.c, containing the adapter and six literal region includes.
- Five headers: linux/types.h, linux/compiler.h, linux/inet.h, linux/hex.h and linux/string.h.
- Five unchanged function regions plus the unchanged IN6PTON macro block.

The source checker resolves all literal includes, requires 13 directed include edges, and binds the exact 12-file closure. Complete original files, the frozen HIA/model sources, documentation and retained checker donor are evidence rather than extra compiler inputs.

The recipe disables builtins, inlining, vectorization, loop-pattern replacement and strict aliasing. It uses -nostdinc and -nostdlib; original strlen and memcpy are provided by the exact original regions. Original public definitions and declarations have hidden visibility. Only the two explicit reference exports may remain dynamically visible, and undefined imports must be absent.

A later authorized build must compile staged oracle.c with the full locked recipe, retain the real -MD dependency file, and require its resolved set to equal the 12 planned files exactly. It must measure the two dynamic exports and zero undefined imports. Source checks do not claim those compiler or ELF observations have happened.

## Source checker and retained scope

The public source-check target is check-linux-in4-pton-v1-host-reference in tools/linux_in4_pton_v1_host_reference.mk. It invokes Python with -I -S -B and writes a source-only report to a new path. It does not provide a compiler or native target.

The checker API reference_files() returns the exact staged-name-to-bytes mapping and fixed host lock. FLAGS, ENVIRONMENT, SUFFIX and EXPORTS expose the future build recipe and interface. The complete host lock is pinned by SHA256 in the checker. Ten generic strict-JSON, identity, path and literal-include functions remain byte-identical to the retained reviewed string-token checker; the donor is parsed as data and is not imported or executed.

There are 17 new fixture files and 15 unchanged copied source inputs. Reports and original request/start/status/stream receipts remain outside the repo. No Git tree, commit or reference is changed by preparation. Runtime adoption and full Linux acceptance remain unchanged, with full acceptance on HOLD.

## Fixed original links

- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/net/core/utils.c
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/hexdump.c
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/string.c
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/inet.h
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/hex.h
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/string.h
