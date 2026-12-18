# Independent bitmap-weight source proof

## Scope and fixed inputs

This review concerns the two HIA source blobs e1d091e162c5632fcd1a60e2b2f229aaa608c0ee and 7bf8ecd76502681d1f081f425acddddf934ad884, the exact Linux definitions at gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, and the LP64 little-endian borrowed-view ABI. It is a source proof. It does not qualify an unproduced object, execute the compiler, or substitute for a future native observation.

The complete nine saved Linux files and six selected fragments have been checked. BITMAP_WEIGHT and __bitmap_weight are in lib/bitmap.c; bitmap_weight and BITMAP_LAST_WORD_MASK are in include/linux/bitmap.h; hweight_long is in include/linux/bitops.h; small_const_nbits is in include/asm-generic/bitsperlong.h. The selected reference header is precisely the recorded preamble followed by these six unchanged fragments. Only the including C harness renames the two reference symbols.

## Domain and memory

Let n be the unsigned 32-bit nbits value. Write n = 64q + r, with q=floor(n/64) and 0<=r<64. Required storage is 8q bytes if r=0, otherwise 8(q+1). The caller supplies an immutable live readbuf throughout the call. The length lane is part of the HIA ABI; it is absent from the original two-argument Linux C ABI.

At UINT32_MAX, q=67,108,863 and r=63. The required extent is 536,870,912 bytes and the last accessed byte offset is 536,870,911. Thus every index, byte offset, cast to 64-bit usize, and offset-plus-byte-index is representable. The highest addressed word begins at 536,870,904. Extra bytes beyond the last required word are ignored. These are universal arithmetic bounds, not an assertion that a 512 MiB fixture has been executed under a 128 MiB campaign budget.

For n=0, the full-word loop test is false and the tail test is false. Neither path reaches the byte reader. The public wrapper only forwards the arguments; it performs no source-level load. Consequently a zero-length null or inaccessible view returns zero under the ordinary borrowed-view ABI. An insufficient nonzero extent reaches the original checked byte-load trap when its first missing byte is needed; the source does not replace that trap with a sentinel.

The original Linux word-pointer interface has its own alignment and valid-object requirements. The HIA reader assembles bytes and additionally accepts unaligned valid views. Equivalence is claimed for well-defined original C inputs and the corresponding byte values, not for undefined misaligned C accesses.

## Exact byte reader

The complete 1,217-byte new reader is the prior fixed find-bit reader with only its declaration identifier changed. At its loop head, after j iterations with 0<=j<=8, the accumulated value is the sum of byte[at+k] times 2^(8k) for 0<=k<j. It loads the next byte only when j<8, shifts by 8j in [0,56], and ORs it into a disjoint lane. A byte is at most 255, so even the highest shifted lane fits in u64. The resulting value is precisely the little-endian 64-bit word. The entire loop and all original checked loads are retained.

## Private word count

At a word-count loop head let w be the remaining word and c the count. The invariant is c + popcount(w) = popcount(original_word). If w is zero, returning c is exact. If w is nonzero, choose the least set-bit position k. Subtracting one clears that bit and sets only lower formerly-zero positions. AND with the old w removes those lower positions as well, leaving exactly w with its least set bit cleared. Thus w & (w-1) has one fewer set bit. Incrementing c preserves the invariant.

The number of set bits strictly decreases. There are at most 64 clearing iterations. The counter lies in [0,64], so its u32 wrap addition never wraps. Subtraction is reached only for w>0, so it does not underflow. This proof covers all 2^64 input words and does not enumerate them or run an HIA interpreter.

## Full-word loop

At the scan block for index i, 0<=i<=q and scan_weight equals the number of one bits in the first 64i valid positions. In particular, scan_weight<=64i. The full branch is reached only for i<q. Its reader returns word i exactly, and the private count returns that word's popcount in [0,64]. The new weight is at most 64(i+1)<=64q<=n<=UINT32_MAX. Therefore int.add.wrap computes the exact mathematical sum. Incrementing i cannot overflow. The rank q-i decreases, giving termination at i=q.

Both HIA and the complete original BITMAP_WEIGHT macro access full words in increasing index order. The proof relies on a stable view; it makes no concurrent atomic-snapshot claim.

## Partial word and original mask

If r=0, no partial word is read and the full-prefix answer is returned. Otherwise 1<=r<=63. HIA constructs (1ULL<<r)-1, so no shift by 64 occurs. Its wrap subtraction does not underflow because the shifted one is nonzero.

In the fixed Linux expression, nbits is unsigned int. Negation therefore computes -n modulo 2^32. Since 2^32 is divisible by 64, (-n)&63 equals 64-r when r is nonzero. Under LP64, ~0UL is the 64-bit all-ones value. Shifting it right by 64-r produces exactly the low-r-bit mask. The source review also compared all 63 legal mask values as ordinary integer data.

The selected last word has at most r set bits. Adding its count to the full prefix yields at most 64q+r=n. The final u32 result remains exact. Invalid high bits cannot contribute, including when every padding bit is one.

## Public Linux value semantics

The exact small_const_nbits macro is true only for compile-time constants in [1,64]. For those n, the public C fast path applies the same low-n mask and hweight_long value. At n=64 the mask is all ones and the provider processes exactly one full word. At n=0 the macro excludes the fast path, so the public C function calls the no-read generic provider. For all other n, the public C function delegates to __bitmap_weight. The HIA public entry delegates through one typed import for every runtime n; these branches have the same value and accessed-word requirements.

## ABI, metadata and effects

Both exports take logical parameters [readbuf,u32], return u32, and declare read+trap effects 10. Readbuf occupies pointer and length machine lanes. Consequently the native interface uses RDI, RSI and EDX and returns EAX; it is three machine words, not the upstream two-word C calling convention. No source allocates, stores, retains a pointer, or returns a borrowed view.

Expected metadata was independently constructed from the wire layout, including every zero-filled byte. Provider metadata is 352 bytes for one export. Public metadata is 672 bytes for an export and one import. Both use HIALVW01/version1, 320-byte records, parameter codes [6,3], result3, effects10, contract1. Export CALL counts are zero; the public import records one external CALL. This is expected source metadata, not an inspection of a produced object.

The existing fixed fdaff graph reader permits parameter codes only in {1,6,7}; direct reuse would reject u32 code3. A future execution observer must use a separately reviewed narrow data-reader adaptation for the exact tuple [6,3]/3/10/1, while keeping all original ELF, symbol, relocation and metadata-padding checks. No HIA type or compiler limit should be changed to work around this reader restriction.

## Finite fixture and limits of evidence

The original 1,414-row fixture had 195 incorrect padding-pattern payloads. Those rows contained zeros where the declared recipe and unchanged oracle required invalid high bits to be one. Their valid-bit answers were still zero, so the old expected stdout and valid-bit count checks alone did not expose the coverage failure. The original package and complete failure findings remain historical evidence. Only a separately checked corrected fixture can close this finding.

The finite guarded C harness has three placements, two HIA exports, and four zero-size pointer controls: 1,414*3*2+4=8,488 planned entries. These planned counts and a source proof are not actual compiler/native results. Subject execution, system-library closure, kernel activation, integrated stack and guest behavior remain outside this review.
