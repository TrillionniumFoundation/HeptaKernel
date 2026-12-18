# Public names and packed-byte find-bit adapter: source proof

## Scope and fixed provider

This is a source-only extension of the existing LP64 little-endian borrowed-view API. The provider remains src/linux_find_bit.hepta.in, Git e23078d8cf68932002bdc6d9ebf8673129fa2f88. Its actual isolated02 report, Git 76fb2b350f17244b25c81ac41be8422c0752acca, records two identical original 58c compiler results and O0/O2 native comparisons. The 6,608-byte provider object is ff34ebe1b23e01ae9e699aa2371f497449efd5f3. That existing component evidence does not execute or qualify either new adapter.

The two new sources retain hepta.hia.program.link-views.v1, the existing operations, and effect mask 10 (read and trap). No allocator, bitmap header, scheduler order, provider source, compiler, linker, Analyzer or boot policy changes. Neither adapter presents the conventional Linux C ABI: readbuf adds a separate extent word.

All total-correctness statements below use 0 <= n <= 2^64-64, a stable valid borrowed view, and unsigned offset s. This is the existing provider's recorded normal termination domain. No broader claim is made for unsigned cursor wrap at the extreme top of the u64 range. In particular, the packed adapter's r=57..63 route still delegates directly to that provider. These limitations are explicit caller contracts, not new acceptance rules.

## Four public HIA names

src/linux_find_bit_public.hepta.in contains four one-block functions. Each passes exactly its readbuf and scalar arguments to the matching existing underscore import, then returns the unchanged u64 result. It has no local buffer access, mutation, allocation, stored view or error translation. Its four external calls are distinct from the provider's already tested native entry wrappers.

The fixed Linux include/linux/find.h functions select either their underscore provider or a constant-size fast path. The fixed include/asm-generic/bitsperlong.h definition admits that fast path only for compile-time 1 <= n <= 64. For an active next search, define M as the mask of bit positions [s,n). The set fast path examines w & M; the zero fast path examines (~w) & M. The generic provider removes positions below s, selects the least matching bit, then clamps any position >=n to n. These yield the same minimum in [s,n), or n. First search is the same statement with s=0. If s>=n both return n without access, and n=0 takes the generic path because small_const_nbits(0) is false.

This is result equivalence for admitted inputs. It does not reproduce the C compiler's inlining decision, instruction sequence, timing, or behavior for an invalid C pointer.

## Packed-byte contract

The new native_linux_find_{first,next}{,_zero}_bit_packed exports use the same HIA readbuf machine ABI, but require only ceil(n/8) readable bytes for an active search. The overflow-free extent formula is floor(n/8)+(n%8 != 0). Bit p means byte floor(p/8), low-bit index p%8. The functions return the least desired bit at or above s and below n, or exactly n. No PMM/scheduler sentinel conversion is present.

The first scan test is s>=n. That branch returns n before any buffer read or provider call, so zero-length inaccessible views are permitted for this no-access case.

Let r=n&63 and q=n-r. The selection has two cases:

1. If r=0, the packed view consists of whole words. If 57<=r<=63, the final partial logical word still occupies all eight physical bytes. In both cases the original provider can safely receive n and the unchanged view.
2. If 1<=r<=56, the final physical fragment has only ceil(r/8) bytes, between one and seven. The provider receives only q. If s<q and it finds a bit, its result is returned. If it returns q, the search continues at q. If s>=q, the provider is not called and the tail starts at s.

Thus the provider never receives a logical size requiring a short last word. Its prefix reads stay within the complete bytes. The adapter never fabricates padding or copies the input.

In the normal domain q<=n<=2^64-64, the full-word index arithmetic and prefix terminal comparison do not wrap. Direct delegation for r>=57 is also within that same domain. Outside the domain only the explicitly delegated operational behavior is retained; no new all-u64 theorem is asserted.

## Checked tail reads and least-bit result

The tail is entered only in the short-fragment case and with q <= s < n. Its initial byte index is floor(s/8); the initial mask is 255<<(s&7). A checked buffer.load reads one octet. XOR with zero selects set bits; XOR with 255 selects clear bits. The widened octet and inversion are each at most 255, so the candidate is also at most 255.

A nonzero candidate is passed to packed_find_low_bit. Its exact body is copied from the provider's linux_find_low_bit, changing only the function name. The nonzero premise holds, and at most seven shifts are needed here. byte_base+low is returned only when below n; otherwise the result is n. A padding hit at or beyond n can occur only in the final byte, and the least-bit property excludes any missed valid position.

For a zero candidate, the byte index advances once. Another byte is read only if 8*next_index<n. Thus every loaded index is below ceil(n/8). At most seven tail bytes are read, each once. All shifts use 1, 3, or a count in [0,7]. The byte progression and result addition are bounded in the normal domain. Even for a short-tail size outside that domain, r<=56 ensures n<=2^64-8, so the local tail advance does not overflow; this does not extend the delegated provider's total-correctness claim.

At every continuation, the desired bits between the original s and the current unexamined position have been ruled out. The provider establishes this for the full prefix; the initial mask handles positions below s; each zero candidate extends the invariant by one byte. The first successful low bit is the global minimum. Exhaustion returns n.

## Boundary table

| n | Packed bytes | Provider limit | Tail bytes |
|---:|---:|---:|---:|
| 0 | 0 | no call | 0 |
| 1 | 1 | 0 | 1 |
| 8 | 1 | 0 | 1 |
| 16 | 2 | 0 | 2 |
| 56 | 7 | 0 | 7 |
| 57 | 8 | 57 | 0 |
| 63 | 8 | 63 | 0 |
| 64 | 8 | 64 | 0 |
| 65 | 9 | 64 | 1 |
| 71 | 9 | 64 | 1 |
| 72 | 9 | 64 | 1 |
| 120 | 15 | 64 | 7 |
| 121 | 16 | 121 | 0 |
| 127 | 16 | 127 | 0 |
| 128 | 16 | 128 | 0 |
| 129 | 17 | 128 | 1 |

The boundaries 56/57 and 63/64/65 follow actual packed bytes, not just a logical 64-bit remainder.

## ABI and remaining evidence

The public module has four functions, four imports and four external calls. The packed module has eight functions, twenty-five blocks, sixty-two typed operations and nine call sites, of which two are imports. Exports use three or four machine argument words. The largest private signature uses one view and three scalars (five words); the widest branch carries one view and four scalars (six words).

A passive line comparison checked value declarations, entry signatures, call argument/results, branch arguments and returns, with no duplicate value definitions. This did not invoke a HIA parser, compiler or executable and does not replace original compiler admission.

tests/linux_find_bit_packed_native/boundary.c.in contains twenty-six literal rows and eight inaccessible-pointer/no-read calls, for 112 planned HIA entries. All physical tail sizes zero through seven occur. Each ordinary input ends immediately before a protected page, and its containing page becomes read-only before the four calls. This tests full-word overreads, logical padding, 63/64/65, mutation and invalid offsets. No test case has been executed.

Future observation can reuse the exact 58c compiler, original view metadata/prelink checks and already observed provider object; recompiling that unchanged provider is unnecessary. New compile/link/native/stack fields stay null. Existing find_bit02 evidence qualifies only the old provider.

The PMM's exact 64+ceil(pages/8) arena representation is compatible with this byte boundary, but reserved-prefix rules, physical-PFN alignment, mutation transactions, validation and UINT64_MAX sentinel still require a separate caller integration. No PMM or scheduler source is changed.
