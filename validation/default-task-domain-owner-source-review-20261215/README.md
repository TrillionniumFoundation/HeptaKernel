# Independent source review: versioned domain ownership

Candidate `0537923058b8f69cf1c60752f74c8ba3b983dfc1` adds the ordinary domain-owner source, ABI and contract document. All three were read completely. **No definite source-level blocker was found.** This is source review only: the new source has no compile, ordinary entry or guest qualification from this checkpoint.

## Exact retained helper semantics

Eighteen complete functions were independently reconstructed from their actual Git sources: eleven from the original anonymous-ownership source and seven from the paired-pool source. Only definition names and internal call names change. Every original and derived byte count and SHA256 matches the ABI. The original providers and guards are not edited.

The new source has32 functions and239 blocks. A separate text-only inventory checks1,561 instruction lines,203 local call sites,271 branch/jump edges, public signatures, local SSA availability, result/effect agreement, reachability and7 borrow/7 loan-end sites. It found no mismatch. The inventory does not execute the HIA or substitute for native compilation or stack proof.

## Why the current occupied set is exact

The original metadata validator independently binds every bitmap bit to the full per-arena free count, including unused-bit and capacity-tail zeros. Six initial owners and every nonzero anonymous book owner must be present, each set must be unique, and the two sets must be disjoint. The final free-count equality uses exactly those two sets. Their count is at most70, so no accepted wraparound can hide an extra owner. These facts together establish complete set equality, not merely membership of selected pages.

Pristine/current metadata geometry is identical. Pristine arenas are wholly confined to the selected half-open domain: slot0 [0xc01000,0x2000000), slot1 [0x2000000,0x4000000). Thus the two current sets are disjoint even though the retained low-level book validator first checks the original broader global address range.

### The second root of copied f16

The adapted `do_current_free_exact(current_owner,domain)` is valid for this contract. It reads metadata and the anonymous book from its first root. Its second root is only used by kind0 `do_count_in_arena`, which delegates to `do_owner_at` for six u64 addresses at domain offsets128..175. The new domain checker already binds that exact list to all six original allocation packets and their occupied bits. It does not claim that the new domain is an old HKUSR001 claim or that the old full claim guard accepted it.

## Refusal and publication

Every public root shape is checked before payload reads. Init then checks the complete domain and all4,640 output bytes before writing. Every normal refusal therefore preserves both roots. On success it copies complete4,096-byte claimed metadata, ends both loans, then writes book version1, generation1, capacity64 and magic last. There is no later fallible provider. The512 book-entry bytes remain zero. This is ordinary private byte publication, with no atomic or release guarantee.

Generation UINT64_MAX remains valid for the original read-only book contract. Future mutators need their own overflow and task-incarnation checks. The new component contains zero imports; the ABI's nested20-call description belongs to the inherited upstream paired-pool producer, not this consumer.

## Explicit remaining trust boundary

The immutable complete pair must already be bound to successful paired-pool initialization and full replay against the current admitted boot snapshot. This consumer does not reconstruct firmware discovery, first-fit order, task identity or physical frame contents. The caller must serialize bootstrap and grant each domain to exactly one live owner. Initializing another empty byte buffer is not another allocation grant.

The fixed standalone budget remains65,536 bytes with3× the full graph bound plus4,096 reserve, including one call-return word. All three new export graphs require fresh measurement. New paging, VM and usercopy consumers, actual two-context/copy-window/page-table placement, selected-task handoff and complete boot/fault/syscall/IRQ proofs remain separate work. No repository script, compiler, native subject, privileged operation, fault probe or guest was executed by this review; no refs were moved.
