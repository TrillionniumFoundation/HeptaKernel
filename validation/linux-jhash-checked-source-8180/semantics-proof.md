# Source argument for checked Linux byte jhash

This document concerns the fixed source `src/linux_jhash_checked.hepta.in` (53404e8993042bb9eaf05e4eaf5ba8e9aef03329). It is a source argument and ordinary source-data check, not a compiler, native, kernel-stack or guest result. The reference is Linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, complete `jhash` body in `include/linux/jhash.h`. The target is x86-64 little-endian with 8-bit bytes, 32-bit unsigned int and 64-bit usize.

## Contract and result separation

Let n and s be unsigned32 values and let the readbuf describe stable ordinary readable memory. For n>0, an admitted view has at least n bytes. The requested extent is computed by widening n to u64 and then casting to usize. No multiplication or truncation is involved. The largest required extent is 4,294,967,295, which fits the declared 64-bit usize.

The first source block branches on n=0. That branch returns the zero extension of (0xdeadbeef+s) mod2^32 before querying the view or loading memory. This equals the original C zero case: the prefix loop and tail finalization are both skipped. For every u32 hash value h there is a seed s=(h-0xdeadbeef) mod2^32, so no u32 constant can uniquely encode failure. The source therefore uses u64: successful hashes occupy [0,2^32-1], and short positive views return exactly2^32. Neither branch writes memory. Claims about arbitrary inaccessible pointers or invented extents are outside the valid resource contract, even when a future low-level probe observes the no-load branch.

## Prefix grouping and address bounds

For n>0 define g=floor((n-1)/12) and r=n-12g. Then 1<=r<=12. At the top of the source scan loop, offset+remaining=n, offset is a multiple of12, and remaining is positive. The loop enters its prefix body exactly when remaining>12. It reads bytes at offset through offset+11, all below n because remaining>=13. The next state subtracts12 from remaining and adds12 to offset, preserving the invariant and positivity.

At exit, offset=12g and remaining=r. In particular n=12 performs no mix prefix and finalizes12 tail bytes; n=13 performs one mix prefix and finalizes1 tail byte; n=24 performs one mix prefix and finalizes12 tail bytes. At n=2^32-1, g=357,913,941, offset=4,294,967,292, r=3 and the largest read offset is4,294,967,294. Every addition for addresses remains below2^32 and therefore below2^64. The source uses wrapping address operations only where these proven bounds exclude any wrap.

Each prefix word reader uses exactly four u8 loads and forms sum(byte[j]*2^(8j),j=0..3). On the target little-endian system this is the numerical u32 returned by the original get_unaligned/memcpy path. Ordinary immutable memory makes the decomposition into byte reads observationally equivalent for this contract; the argument does not cover volatile, MMIO, concurrent mutation or externally visible read side effects.

## Unsigned lane arithmetic and rotations

The source initializes all three lanes to (0xdeadbeef+n+s) mod2^32. This uses byte length n, unlike the separate word-count jhash2 interface. Every lane addition, subtraction and XOR has u32 result. Thus every lane supplied to a rotation is already reduced modulo2^32, as in Linux unsigned-int arithmetic.

For each private rotate call the literal k is in {4,6,8,11,14,16,19,24,25}. If x is u32, widening to u64 then shifting left by k has value at most (2^32-1)*2^25<2^57. The checked left shift therefore cannot lose a value bit or exceed its width. Narrowing its low32 bits and ORing x>>(32-k) equals Linux rol32(x,k). Both shift counts are strictly between0 and32. No assertion about arbitrary external calls to this private helper is needed: all of its source call sites have the listed fixed counts.

The complete six-round mix sequence is preserved from the already frozen jhash2 source, with only read/rotate private-name changes and the prefix iteration count changed from3 words to12 bytes. The complete seven-round final helper is retained byte for byte after its private names change. Full original/candidate texts and complete reverse substitutions are recorded in source-relation.json; these data equalities do not by themselves extend the parent's actual native qualification to this new export.

## Descending tail equivalence

The source reaches its tail only with 1<=r<=12. At each step its remaining value t identifies the next byte index j=t-1. It loads byte[offset+j] and computes addend=byte*2^(8*(j mod4)). The addend is below2^32 because a byte is at most255 and the shift is at most24. It updates a if j<4, b if4<=j<8, and c if8<=j<12, then decrements t.

The index sequence r-1,r-2,...,0 is exactly the read and add sequence of the original switch fallthrough. For indices11,10,9,8 it updates c with shifts24,16,8,0; indices7..4 update b; indices3..0 update a. Each add wraps independently at32 bits. Once t=0, the source calls final exactly once and zero-extends c to the u64 success result. Because n=0 returned before admission and scan, no zero-tail finalization occurs for an empty key.

The authored data check enumerates all12 tail schedules and verifies their complete index/lane/shift lists. It also verifies source SSA uniqueness, block-local use-before-definition, call/edge type and arity, block reachability, private call DAG, all complete parent/candidate substitutions, and the exact352-byte metadata prediction. It does not run any candidate function or ask the compiler to admit the source.

## Termination and resources

For every finite valid input, the prefix loop decreases positive remaining by12 until it is at most12, the tail decreases t by1 at most12 times, and each word reader increases its index to4. Helpers have no recursive call cycle. The resulting source performs O(n) byte reads and uses no buffer mutation, returned resource, allocation or ownership transfer.

The only public export takes an immutable readbuf and two u32 scalars and returns u64. Its effect mask is read|trap=10. The trap effect remains part of the HIA type because the implementation uses checked shifts and resource loads; on the stated admitted domain the foregoing bounds show their intended accesses/counts are valid. Compiler borrow checking and emitted object identities remain unobserved until a separately authorized compile.

## Exact C reference and target scope

The standalone GNU11 reference includes the complete, fixed earlier reference containing original rol32/mix/final/initval. It adds the complete original byte jhash body and the exact original get_unaligned, __get_unaligned_t, __always_unused and C11 _Generic unqualified-scalar definitions. The latter expands the actual Linux read path to __builtin_memcpy. The full packed_struct.h dependency is retained for provenance; its helpers are not substituted for that macro.

Compile-time checks explicitly require x86-64 LP64 widths and little-endian order. The original Linux byte jhash result depends on endianness: its prefix uses native u32 reads while its tail packs little-endian bytes. Therefore this component does not claim equivalence on a big-endian target or on ILP32.

A future fixture must call the original reference on an independently allocated/aligned copy of the bytes. This avoids relying on the C semantics of an unaligned u32 pointer conversion in the original prefix expression. Candidate readbuf views may be unaligned because their source loads only u8. The fixture must compare all64 candidate result bits, keep short-view/no-backing cases separate, and preserve the complete input span after each call.

## Qualification boundary

This core packet provides complete source, original reference material, ABI, metadata prediction, inverse relations and the authored source-data check. It has zero new HIA compiler, GCC, native, Analyzer or guest executions. No object, emitted metadata, link, stack bound, guard-page run or kernel integration is claimed. The separately qualified jhash2 component and fixed-word component retain their own evidence and are not relabeled as this component.

## Metadata review correction

The canonical format is a32-byte header and a320-byte record: five u64 scalar fields, sixteen u64 parameter slots, a128-byte name and three u64 symbol/calls/contract fields. The name starts at200 and the final three fields at328. An earlier author prediction and checker used192; both are preserved in history. The corrected checker rejects those old bytes and accepts the independently reconstructed prediction. Its source-count/check-name summary is unchanged, so the new execution record binds the corrected method and metadata explicitly. Fourteen duplicated provenance labels now use actual Linux repository-relative paths. HIA and reference C remain unchanged; no executable qualification is claimed.
