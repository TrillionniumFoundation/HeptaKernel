# Independent packed-weight and PMM source argument

This is a review of the exact six source materials at commit 7bf6a68d635108937412fe4c67e75de3c1e21c87. No HIA compiler, linker, native entry, Analyzer, PMM or guest was invoked.

## Packed input boundary and termination

Write the unsigned 32-bit input as n = 64q + r, with 0 <= r < 64. The original e1d091 provider receives 64q, so it reads exactly the first 8q bytes and has no masked-word read. This prefix fits the declared packed extent E = ceil(n/8) = 8q + ceil(r/8).

After k complete tail bytes, the source maintains scan_at = 8q+k, scan_bits = r-8k and scan_weight equal to the population of all previously consumed valid bits. The full-byte branch requires scan_bits >= 8, decreases it by eight and increments the index by one. It takes at most seven iterations. The remaining width is 0..7. Width zero does not load a byte; positive width reads the one remaining admitted byte and masks with (1<<width)-1. Every load index is strictly below E. For n=0 the provider receives zero and the adapter takes no load branch.

For all n <= 4294967295, q <= 67108863, 64q <= 4294967232, E <= 536870912 and every load index <= 536870911. The prefix cast back to u32 is exact. Constant shifts 6 and 3, final shifts 1..7 and all additions/subtractions are within their represented range. Accumulated weight is bounded by consumed valid bits and finally by n, so the u32 wrap-add instructions do not wrap on this domain. Each Kernighan iteration clears exactly one set bit; its copied helper terminates within64 iterations, and within8 for an adapter byte.

Short declared views retain the original checked-load failure behavior. The equivalence argument assumes the view describes stable readable bytes; it does not claim a raw Linux pointer ABI or memory authentication.

## PMM set identity and exact rejection order

The complete request/header/geometry/length/padding admission precedes the new blocks and is byte-identical to d641. It establishes 1 <= count <= 65536, 0 <= reserved <= count, and at least64+ceil(count/8) readable state bytes. The new population end count+512 is at most66048 and exactly requires that existing length. The header-only request requires64 bytes. No new rounded word capacity is assumed.

The zero-search interval is [512,512+reserved). It is empty when reserved=0, in which case the original packed search returns its end without loading. Otherwise it rejects exactly when a reserved allocation bit is zero. This is the same first possible bitmap failure as the previous repeated-zero scan.

Let A be the set of set-bit positions of the stable state. With W(t)=|A intersect [0,t)|,
W(count+512)-W(512)=|A intersect [512,count+512)|.
The two intervals are nested, so the unsigned subtraction is nonnegative and at most count. Subtracting it from count is exactly the previous zero-count result. The header bits may be arbitrary values satisfying the original metadata rules: subtracting their complete population removes them rather than assuming they are zero.

The original tail search is still performed before the original free-count comparison. Thus a bad bitmap tail returns4 even when the declared free count would also mismatch; only an accepted reserved prefix and clean tail reach code5. The earlier impossible declared-free-count geometry check still returns3 before either bitmap test, as it did in the baseline. Shape1, metadata2, geometry3, bitmap4, count5 and success0 are unchanged.

The complete f0 read borrow, loan.end and read_word function are byte-identical. Request/state/unused retain the original live, pairwise-disjoint-root and stable-input preconditions. The unused mutbuf is untouched. No write instruction is added. This is not an atomic or SMP snapshot argument.

## Source structure and future machine qualification

The independent inert text check verifies every declaration, local operand, call and branch argument, result type, effect subset, export, constant range, reachable block and acyclic call graph. Packed has2 functions/10 blocks and one external CALL source site. PMM has3 functions/21 blocks and four external CALL source sites: one reserved-zero search, two packed-weight calls, and one tail set-bit search. Function machine words never exceed6.

Source-derived metadata expectations are packed1export+1import=672bytes and PMM1export+3imports=1312bytes. Packed/provider use the exact logical signature [6,3] ->3, effects10, contract1. PMM f0 remains [6,7,7] ->3 and the two find-bit imports remain [6,1,1] ->1. A future mixed-object byte checker must admit these exact role-specific signatures while retaining all original symbol, span, metadata, padding and CALL checks. Neither the old fdaff parameter set nor the single-weight helper's [6,3]-only predicate alone qualifies the combined graph.

The proposed six-object PMM experiment and exact packed-tail/zero/short-view guards have not been performed by this review. Original compilation, native comparison, whole linked bytes, stack obligations and active allocator/COW/guest qualification remain pending.
