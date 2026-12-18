# Linux LP64 bitmap search

The HIA provider exports `_find_first_bit`, `_find_first_zero_bit`,
`_find_next_bit` and `_find_next_zero_bit`. It consumes an immutable
`readbuf` plus unsigned 64-bit size/offset and returns an unsigned 64-bit index.
The native ABI carries the buffer byte-length lane. The implementation and
[proof](linux-find-bit-proof.md) preserve the fixed Linux unsigned cursor
semantics; the original link-views compiler/profile remains unchanged.

## Public names and packed tails: actual native qualification

The public-name adapter exports `find_first_bit`, `find_first_zero_bit`,
`find_next_bit` and `find_next_zero_bit`. The packed adapter accepts a buffer
with exactly `ceil(size / 8)` accessible bytes, reuses the original provider
for complete words and reads the remaining tail bytes individually.
[The adapter proof and contracts](linux-find-bit-public-packed-proof.md)
describe the inherited domain, typed imports and immutable-buffer requirements.

The [actual local report](../validation/linux-find-bit-public-packed-local-8180/original/report.json)
records the following completed operations:

| Operation | Actual result |
| --- | --- |
| Original HIA compilation of the public adapter | Two successful calls; identical complete 4,584-byte objects |
| Original HIA compilation of the packed adapter | Two successful calls; identical complete 8,464-byte objects |
| Provider reuse | Original 6,608-byte object retained; zero provider recompilations |
| Typed linking | 12 exports, 6 imports and 6 external CALL relocations agree |
| Physical native linking | One successful GCC14 command; all three HIA text sections and 5,856 metadata bytes checked |
| Packed native execution | One successful process; **112 calls**, comprising 26 rows × 4 searches and 8 no-read boundary calls |
| Public-adapter native execution | Zero calls in this campaign; compilation, typed binding and physical linking are qualified |

All six actual commands returned zero with empty error streams. The 26 rows
include non-word-aligned lengths such as 65 and 129 bits. The fixture places
the exact accessible byte extent against an inaccessible page, protects the
input as read-only during calls, and checks that all input bytes remain
unchanged. Zero-length and out-of-range offsets use no-read guards.
The complete original stdout ends with `DONE,26,8,112`.

The [root byte review](../validation/linux-find-bit-public-packed-local-8180/root-original-byte-review.json)
independently checks the complete gzip/TAR and every one of its 57 original
members, including modes, source, compiler outputs, linked executable, command
receipts and streams. The [executed source package](../validation/linux-find-bit-public-packed-native-source-8180/README.md)
retains the exact runner, plan, stdin payload and the earlier unexecuted source
history. This campaign ran locally with Python 3.13.5 and GCC14; it is not a
GitHub Actions result.

## Earlier arithmetic and source evidence

The earlier source campaign covers 2,228,224 exhaustive 16-bit searches,
5,960 boundary searches, 40,960 random searches, 14 no-read guards, six
high-u64 returning cases and eight negative controls. Its unchanged SMT stream
produced 13 UNSAT and 8 SAT results, with witnesses checked. Those arithmetic
checks remain distinct from the actual HIA/native observations above.

## Integration work

The qualified packed helper is available for consumer integration. PMM and
scheduler consumers require their own exact-source compilation, native behavior
checks and, where activated, kernel runtime checks. The adapter does not supply
a Linux raw-pointer C ABI. This component qualification does not close boot101,
interrupt nesting, SMP or full Linux acceptance.
