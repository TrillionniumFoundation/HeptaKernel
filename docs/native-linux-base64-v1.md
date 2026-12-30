# Linux Base64 conversion: source-only adapter draft

## Status and fixed inputs

This component is an ordinary byte-format conversion. The current deliverable is source for review. No author CLI, model campaign, HIA source interpreter, compiler, original C, subject library, native entry, KUnit suite, RNG or benchmark has been run for this component. A later approved source campaign must record its actual results separately. Native machine code, stack measurement and integration remain pending; global Linux acceptance stays HOLD.

The complete upstream files are pinned to gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d:

| Original file | Bytes | Git blob |
| --- | ---: | --- |
| lib/base64.c | 5,351 | 325c7332b049288421bb8d059bfbe09c6e210492 |
| include/linux/base64.h | 607 | a2c6c9222da36a308c4f91267e9c70a4c48c2e5b |
| lib/tests/base64_kunit.c | 10,616 | f7252070c3593b4a8f68734e11f0f22f606d3c8a |

They are retained unchanged beneath tests/linux_reference/base64_v1_locked/. The source lock also identifies the complete encode/decode function regions and the original forward/reverse tables and macros. The originals are available at the [fixed Linux source](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/base64.c), [header](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/base64.h), and [KUnit file](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/tests/base64_kunit.c).

The workspace is an independent fixed-input snapshot without .git, not a complete clone. Its 50 unchanged ordinary toolchain files are copied by exact byte/SHA/Git identity from the qualified IPv4 native snapshot. The previous four stopped scopes remain stopped. No generic helper or lock is changed. Two complete published IPv4 source donors are retained as inert text: the typed author and source interpreter from source commit 1eb1c6783de4d11e9b36ad4ed654dc8b4b861f20.

## Versioned ABI and admission

Both exports return one u64 and use six physical words:

| Export | Logical parameters | Codes | Effects |
| --- | --- | --- | --- |
| native_linux_base64_encode_v1 | source:readbuf, destination:mutbuf, padding:u64, variant:u64 | [6,7,1,1] | 14: read, write, trap |
| native_linux_base64_decode_v1 | source:readbuf, destination:mutbuf, padding:u64, variant:u64 | [6,7,1,1] | 14: read, write, trap |

The source view length is the original nonnegative int length: 0 through INT32_MAX. Destination length is 0 through INT64_MAX. The entire padding word must be 0 or 1; the entire variant word must be 0, 1 or 2. There is no low-word conversion or implicit Boolean normalization. Logs and fixtures retain the original u64 words.

The two roots must be physically disjoint. Admitted extents are fully resident; the source remains stable and the destination is exclusive. Empty extents are allowed. A native original-C fixture must still provide pointers belonging to real owned objects for pointer subtraction, including zero-length conversion. No concurrency, volatile access sequence, MMIO, signal recovery or transactional conversion is claimed.

All metadata, return-domain and capacity checks precede every byte load and store. A refusal returns 18446744073709551360 (u64(-256)) and preserves both entire roots. An ordinary decoder syntax/pad-bit error returns 18446744073709551615 (u64(-1)); it preserves bytes from completed quartets that have already been written.

For source length n, the content-independent sufficient destination capacities are:

- Encode: let q=n//3 and r=n%3. Capacity is 4*q, plus zero for r=0; otherwise add 4 when padded, or r+1 when unpadded.
- Decode: let q=n//4 and r=n%4. Capacity is 3*q, plus r-1 only when unpadded and r is 2 or 3.

The encode capacity must also be at most INT32_MAX. Consequently the largest admitted encodable input is 1,610,612,733 bytes with padding or 1,610,612,735 bytes without padding. The next length is refused before source access, even if destination capacity is enormous. Decoding's maximum bound is already within the int return domain.

The bounds are sufficient rather than content-sensitive minimal sizes. A padded final quartet such as "Zg==" writes one byte but still requires three destination bytes. Padded malformed source lengths 1, 2 and 3 require zero output capacity and fail without reading their source bytes. Empty conversion returns zero without byte access. No terminator is required or appended.

## Exact conversion and error effects

Variant 0 is STD with the final two symbols +/; variant 1 is URLSAFE with -_; variant 2 is IMAP with +,. All other 62 symbols are the ordinary ASCII upper/lower letters and digits. Encode treats every input byte, including NUL, as data. Decode accepts only the selected alphabet and the exact allowed final padding; it does not skip whitespace or stop at NUL.

A complete valid quartet is decoded and its three bytes are written immediately. If a later quartet is invalid, the previous destination prefix remains written. Only an invalid final quartet with padding enabled, exactly four remaining source bytes and a final '=' is reconsidered as a two- or three-symbol padded tail. A two-symbol tail requires four zero unused bits; a three-symbol tail requires two. A failing tail contributes no stores.

Examples with initially unchanged destination bytes after the written prefix:

| Input / mode | Return | Destination effect |
| --- | ---: | --- |
| Zm9v==== / padded STD | u64(-1) | Writes foo, then preserves the rest |
| ==== / padded STD | u64(-1) | No stores |
| Zg== / padded STD | 1 | Writes f |
| Zg / padded STD | u64(-1) | No loads or stores |
| Zg / unpadded STD | 1 | Writes f |
| Zh or Zm9 / unpadded STD | u64(-1) | Nonzero unused bits; no tail stores |
| Zm9v / either padding mode | 3 | Writes foo |

The HIA uses explicit unsigned validity and pad-bit predicates. It has no lookup buffer, external table or runtime C dependency. Alphabet and reverse helpers use ASCII range and variant comparisons.

## Original C reference profile

The original reverse map is s8 with -1 for invalid bytes. Those values are promoted to signed int and left-shifted in the original decoder. This is not portable ISO C for negative operands. The intended reference profile therefore explicitly requires GCC's documented signed bitwise representation and signed-left-shift extension, together with LP64, 32-bit int and 8-bit signed/unsigned byte types. The -fwrapv option alone is not a justification for negative signed left shift.

The [official GCC manual, Integers section](https://gcc.gnu.org/onlinedocs/gcc/Integers-implementation.html) describes two's-complement values, signed bitwise representation, sign-extending right shift and its signed-left-shift C extension. The actual complete HTTP GET is preserved outside the repository in upstream-provenance: 5,679 bytes, SHA256 b7c6d4d8720e3db4a0508aee4241cc1d7950b252bae18f0682dfd2e9c07d5561; its request/response metadata and original web-tool response are also retained. No actual C compiler has yet been qualified against this component.

Under that documented profile, every valid sextet is between 0 and 63 and the combined full-group value fits 24 bits. Any invalid -1 shifted by 0, 6, 12 or 18 keeps signed bit 31 set, and OR cannot clear it. Thus the original negative test is equivalent to "at least one invalid sextet." Its two tail masks are equivalent to explicit invalid rejection plus the required zero unused bits. This equivalence does not assert ISO C definedness.

## Arithmetic, bounds and termination

The only division-by-three operation is metadata arithmetic. Set m=2,863,311,531=(2^33+1)/3. For n=3q+r with 0<=r<=2,

n*m = q*2^33 + q + r*m.

For n<=INT32_MAX, the remaining term q+r*m is nonnegative and at most 6,442,450,944, below 2^33. Therefore (n*m)>>33 is exactly floor(n/3). The product is below 2^63. All capacity additions and multiplications fit u64; the encode return bound is checked before conversion.

Encoder full groups advance by three source bytes; decoder full groups advance by four. Both indices stay within the admitted int extent. Emission loops perform at most four or three stores. Every checked shift has a nonnegative amount below 64: encode symbol shifts are 18,12,6,0; decode group shifts are 16,8,0. Tail shifts are fixed. Every store index lies in the sequential prefix below the checked capacity. Encode reads exactly n source bytes on success; decode reads at most n+3, including the reread of a final padded tail. It never reads destination bytes.

The complete template has four functions, 80 blocks and 434 source instructions. Every block has at most 15 operations including its terminator and at most 15 physical parameter words. Calls are acyclic with maximum depth two.

A conservative dynamic bound is 300*n+1000 interpreted instructions. For a full encode group, counting every public-function instruction once, three additional symbol-loop/body visits and four complete symbol helpers gives 136+3*(2+15)+4*39=343, below 400. For a full decode group, the analogous cover is 207+2*(2+12)+4*52=443, below 600. Metadata and the final finite tail fit within the remaining constant 1000. Thus both group totals fit well below 300*n+1000. The full-domain arithmetic bound is 644,245,095,100; this is a proof bound, not a claim that a maximum-domain fixture was allocated or executed.

The source evaluator uses that linear budget for the actually allocated fixture size. Logical large metadata probes run only when the independent model proves a no-data refusal. No metadata-admitted huge view is backed by a short buffer. The existing generic native stack budget remains 65,536 bytes and has not been measured for Base64.

## Independent oracle, fixtures and planned source campaign

The Python oracle imports neither HIA nor its author. Encoding uses the standard-library Base64 operation and alphabet translation. Decoding first identifies the maximal alphabet-only complete-quartet prefix with a regular expression and decodes that segment independently. It then checks the remaining tail shape and verifies canonical unused bits by decoding and re-encoding the tail. If the tail fails, only the previously decoded complete-prefix bytes are applied to the original destination. This avoids turning a late failure into an artificial whole-output rollback.

The vector fixture retains 60 direct literal calls from the fixed KUnit source, with exact byte offsets and source lengths, plus the six relational variant calls associated with the literal sample 00 fb ff 7f 80. The original error helper asserts only -1; it does not assert destination preservation. Any expected failure-prefix bytes in this component come from the independent model. The call containing the five-character literal "Zm==v" explicitly passes length four and is retained as source bytes "Zm==", with the complete literal storage recorded separately. The NUL-containing arrays are preserved as four bytes. Neither KUnit registration, benchmark helpers nor get_random_bytes is executed.

The planned deterministic catalog includes all input-byte values in one- and two-byte encodings, all reverse-map byte values at each quartet position, every tail sextet value, selected cross-alphabet inputs, errors after valid prefixes, exact and short capacities, empty views, strict full-word parameter refusals and allocated inputs beyond the old 4096/8192 draft limits. Mathematical maximum-length checks do not allocate those lengths.

Three exact single-point variants distinguish independent failures:

| Variant | Witness | Correct / incorrect result |
| --- | --- | --- |
| urlsafe-slash | encode ff, unpadded URLSAFE | _w / /w |
| ignore-tail-pad-bits | decode Zh, unpadded STD | -1 unchanged / 1 and byte f |
| drop-complete-quartet-writes | decode Zm9v====, padded STD | -1 with foo prefix / -1 without that prefix |

The author accepts only the correct complete template and those three exact alternatives, then applies the unchanged typed CFG/SSA/view-origin parser. The public contract accepts only the correct template. Its four parser definitions are byte-identical to the retained IPv4 donor. The evaluator's complete instruction/call/terminator method is also byte-identical to that donor; only initialization, budget ticking and run-time budget assignment change.

The planned source campaign records complete ordered load/store traces, reconstructs both roots, checks the monotone store prefix and untouched suffix, and uses eight calls on the same actual Python bytearrays with three explicit caller updates. These are source interpretation facts only after execution; they are not native allocations or original-C observations. Current source generation does not claim a passed campaign.
