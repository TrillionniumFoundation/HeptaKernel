# HIA bounded Linux IPv4 parsing

## Implementation and completed source observations

The export **native_linux_in4_pton_v1** implements a bounded owned-view adaptation of Linux **in4_pton** from gregkh/linux commit **7595a62d45ee1a2297eafa5f2ef5d0a45142d84d**. The source lock retains six complete upstream files and exact parser, classification and declaration regions. The existing inet4_pton caller supplied consumer context.

The HIA implementation has four functions, 46 blocks and 187 instructions including 46 terminators. Maximum static call depth is two. Four shared parsing and view-origin verification functions remain identical to the retained donor.

The completed source campaign executed 1,100 calls: 1,076 ordinary cases, 17 invalid-metadata probes, four calls reusing the same Python root objects, and three deliberately incorrect templates. It retained all 19,303 virtual byte accesses and two caller updates. The longest observed source execution took 17,616 interpreter steps at maximum depth two. Eight independent literal checks passed.

An independent review read the complete HIA, ABI, author, model and interpreter, then checked all already saved observations without repeating execution. It reconstructed 9,455 source loads and 9,848 result stores and verified object identity through the reuse chain. C/native qualification, machine stack measurement and kernel caller adoption remain pending. Full Linux acceptance remains HOLD.

## Interface and result packet

| Logical input | Physical representation | Contract |
|---|---|---|
| source | pointer plus u64 length | Stable readonly bytes; extent at most INT32_MAX |
| result | pointer plus u64 length | Exclusive mutable view of exactly 12 bytes |
| srclen | u64 | Canonical sign extension of int32 |
| delimiter | u64 | Canonical sign extension of int32 |

Logical types are [6, 7, 1, 1], physical argument words are six and effects are 14. The two complete admitted views must be resident and physically disjoint.

Canonical int32 arguments occupy [0, 2147483647] or [18446744071562067968, 18446744073709551615]. Shape and scalar checks precede all data access. Invalid encodings, invalid extents and unavailable required source bytes return **18446744073709551360** (-256 modulo 2^64), preserving every result byte.

| Return | result bytes 0–3 | result bytes 4–11 |
|---|---|---|
| 1: Linux parse success | Four IPv4 octets in network order | Parser end offset, little endian u64 |
| 0: Linux parse failure | Previous bytes preserved | Failure end offset, little endian u64 |
| -256 modulo 2^64: bounded refusal | Previous bytes preserved | Previous bytes preserved |

The caller supplies the complete packet. All stores follow the admitted parsing decision; no source reads follow publication. Normal parse failure writes eight bytes, success writes twelve, and bounded refusal writes none.

## Length, classification and stop rules

Every negative srclen first requires a resident NUL, matching the original preliminary strlen. This includes -2 and INT_MIN. Missing NUL causes refusal before publication even if an earlier colon could end the later parse.

For nonnegative srclen, count exhaustion supplies a virtual NUL without reading another byte. Every earlier required read must fit the actual view. A requested count may exceed that view when an earlier decision makes the unavailable suffix unnecessary. Unused suffix bytes need no terminator.

The fixed interpretation is eight-bit signed plain char, 32-bit int and defined two's-complement signed integer wrapping. Classification preserves this priority:

1. Source NUL or an exact signed-char delimiter match is terminal.
2. Colon terminates a complete fourth group.
3. Dot separates groups unless explicit delimiter matching already selected it.
4. ASCII decimal digits extend the group.
5. ASCII A-F and a-f are hexadecimal characters and invalid IPv4 digits.
6. Other bytes terminate only when delimiter is -1.

Explicit delimiter matching precedes the usual meaning of a digit, dot or hexadecimal letter. Byte 0xfe matches delimiter -2, but not positive 254. Delimiter -1 permits unknown terminal bytes while still rejecting hexadecimal letters.

Every group needs a digit and a value at most 255. A fourth dot fails at that dot; overflow fails at its first overflowing digit. Thus 256.0.0.1 fails at offset 2 and 1.2.3 fails at offset 5. Leading zeroes retain the original interpretation.

## Tagged accumulator equivalence

The original parser combines classification flags and value in signed int w. HIA stores value and digit presence separately. Under the specified wrapping interpretation, write

\[
w \equiv 2^{16}T+v \pmod{2^{32}}.
\]

A decimal character d is classified as 0x30000+d. A continuing group has 0 <= v <= 255, so the next low value is at most 2559 and cannot carry into bit 16. Hence

\[
v'=10v+d,\qquad T'\equiv10T+3\pmod{2^{16}}.
\]

After a digit, T' is odd and cannot be zero. Original w == 0 therefore means exactly that no digit has been seen, including after arbitrarily many leading zeroes. Its low-16-bit overflow test is HIA's value check; after acceptance the low byte is the same octet. The independent review verified this reduction against the original source. The later C reference must retain signed plain char, defined wrapping-int options and exact original dependencies.

## Model, observations and incorrect templates

The independent model uses regular-expression decimal spans, immutable byte slices and the first overflowing prefix to compute the expected packet and end offset. Shared module loading, view handling and instruction execution in the source interpreter remain identical to the pinned donor. Trace validation reconstructs complete roots from observed accesses.

The schedule includes all 256 trailing bytes under four delimiter choices, explicit delimiter precedence, negative lengths and canonical int32 boundaries, signed high-byte matches, missing required reads, NUL and count exhaustion, long leading-zero groups, overflow positions and preservation of the old IPv4 bytes on normal failure.

Four successive calls retain the same Python source and result objects: success; normal failure preserving the old address and updating end; invalid metadata preserving the whole packet; and successful recovery. Two caller updates are separately recorded.

| Incorrect template | Observed defect |
|---|---|
| octet-limit-256 | Accepts group value 256 |
| colon-not-terminator | Loses the original fourth-group colon stop |
| skip-failed-end | Omits end publication on normal failure |

Each has an admitted witness in the source campaign. The author validates the correct template and these three exact isolated alternatives; its public contract accepts only the correct template.

The complete source journal is 1,279,661 bytes, SHA256 **e47fae7f7b32bdb1eeff5d6e47e44bfcdf9c1e2a9cd0acf3b7d8fed631c213a8**. The source report is 5,415 bytes, SHA256 **4c9342247f58bfc0537cf374468cb62e42e8f613a75f8fb10cd0c8d06e1c5bfa**. These records describe virtual source execution; machine-code load/store traces remain unmeasured.

## Native qualification work

Next are an exact original-C reference, HIA/Core compilation under unchanged shared policy, static export stack checks, actual native comparisons, three incorrect machine implementations and independent verification of saved observations. Protected host-page cases and repeated actual allocations must preserve the distinct packet failure outcomes. Actual compiler inputs and streams, C dependencies, complete output bytes and process outcomes will be retained when observed.

Default runtime adoption and full Linux acceptance remain unchanged. The native stack budget remains 65,536 bytes; source step count is a separate measure.

## Fixed original sources

- [net/core/utils.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/net/core/utils.c)
- [include/linux/inet.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/inet.h)
- [include/linux/hex.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/hex.h)
- [lib/hexdump.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/hexdump.c)
- [lib/string.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/string.c)
- [include/linux/string.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/string.h)
