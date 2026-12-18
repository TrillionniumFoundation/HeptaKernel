# Linux bitmap_empty and bitmap_full

The new `src/linux_bitmap_empty_full.hepta.in` supplies the two public bitmap predicates from pinned Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The pinned `bitmap.h` defines these as inline functions; there are no generic `__bitmap_empty` or `__bitmap_full` definitions in the complete pinned bitmap source/header. Each new HIA function extends its unsigned32 bit count exactly to u64, calls the already qualified corresponding first-bit search, and compares its answer with the count. The provider is reused unchanged, including its complete6608B object `ff34ebe1b23e01ae9e699aa2371f497449efd5f3`.

## Contract

The borrowed ABI is `(readbuf,u32)->bool`: pointer and byte extent followed by an unsigned32 count, with a canonical0/1 HIA result. It is not the raw Linux C two-word pointer/count ABI. A conventional fully backed view supplies `8*ceil(nbits/64)` stable read-only bytes. This is the original word-backed representation, not a packed last-byte-only extent. Arbitrary final-word padding bits and extra bytes do not change the result. The provider reads checked bytes, so unaligned HIA views are allowed.

For an empty range both predicates return true without loading memory. A valid set bit makes `bitmap_empty` false; a valid clear bit makes `bitmap_full` false. Either decision can return before an unavailable later suffix. A byte actually reached beyond its borrowed extent takes the existing HIA trap. Shared read-only aliases are admitted, with no write, retained borrow, atomic snapshot or concurrent-writer promise.

The u32 domain bounds the largest necessary extent at536870912 bytes and the largest read offset at536870911. The provider's next-word bit boundary is at most4294967296, so its historical near-u64-wrap limitation is unreachable through these two wrappers.

## Frozen source and reference evidence

The source relation gives three complete forward/inverse HIA replacements against the existing public find wrappers, preserving the old source and provider. The metadata specification is1312 bytes for two exports and two imports. The graph reader extends one type predicate only for the two exact bool/u32 public records; all original symbol, CALL, record, extent and ELF checks remain.

The reference header contains13 complete selected original macros/functions, including both public bitmap routes, both public find routes, the two generic first searches and their shared macro/helper. The harness's LP64 definitions, name aliases, pure-expression `min`, and `GENMASK->__GENMASK` binding are explicit. No claim is made that a complete Linux tree was compiled.

## Data checks completed; native execution pending

The bytewise builder and independent per-bit oracle each ran once under isolated Python3.13.5 and exited0. All1400 rows,2225280 payload bits,2181790 valid bits and10 wrong-result controls passed. The full311776B fixture,368410B plan and173560B expected stdout are preserved. These data checks did not call HIA, a C compiler, the C reference or a guest.

The planned native harness reuses the original protected-page helpers. It calls both unary exports on the same immutable view at three placements: page start, immediately before a guard with the declared extent, and unaligned. Across140 lengths and10 patterns this is8400 normal entries, plus4 zero-range null/PROT_NONE entries,6 early decisions at65/129/UINT32_MAX, and8 sequential checked-short-view trap controls. Expected totals are8410 returns and8418 direct HIA entries. Additional nested provider entries are counted separately. The reference is evaluated dynamically and at all140 literal fixture lengths.

## Finite execution closure

The source plan fixes31 input files totaling1350733 bytes. A separate frozen observer/request must bind the actual source checkpoint before execution. Planned commands are two original58c compilations of the new source only, one GCC14 version query, one GCC14 link/build, and one native run. The old provider is never recompiled. Typed linking requires six total exports, two exact imported signatures and two CALL relocations, followed by complete relocated-text/metadata checks.

Original600s/120s/60s/128MiB/64MiB/2GiB supervision and full streams are retained. Every actual task path and measured tool is charged. No old campaign or bootstrap is replayed. New compiler/object/link/native qualifications remain null in this source package, and there is no allocator, kernel or boot101 activation.
