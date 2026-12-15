# Domain-aware VM private transition: proposed next boundary

This is a source-based design checkpoint. It adds no production implementation, does not execute a compiler, gate, HIA entry, privileged provider, or guest, and does not authorize a physical operation. The completed request candidate remains commit `5935919b7f9a2695d0f61bf9ef6fcfaecfbe9684`; its author self-review is `7117b4b714a09a240c1da13894909b20d534ff49`. This document proposes the next complete ordinary conversion rather than adding a PMM-count-only wrapper.

The accompanying report binds 12 complete source/ABI files and 25 selected original function bodies. Its original VM, PMM, map, shadow, and zero sources are fixed to `4ae54efdf34ccb95401f1f1810d31331fe3efb00`. It records byte identities, source-derived ordering, proposed layouts, and unimplemented obligations separately.

## The constraint that controls the design

The original `ac_allocate` does not allocate every page and then clear them. For each page it copies the current staged metadata, invokes the original PMM allocator, checks the u32 result and full reply status, constructs the zero request, invokes privileged `ac_zero`, and only after zero returns 0 retains that page address and advances to the next allocation. A failure stops this sequence immediately.

Consequently, removing `ac_zero` from a copy of that helper would change its contract. A normal buffer component may compute a **conditional private resource proposal**, but it must not say that its allocations were physically cleared, that it preserves the physical failure ordering of the original helper, or that its final staged state may be published.

The next ordinary component should retain the entire resource conversion: original PMM query/allocation/release, original anonymous-book transition, complete selected-domain ownership reconciliation, final PMM count, original shadow-page construction, and the new complete stage consistency check. Its mmap output carries one unresolved zero obligation per allocated page. It never accepts a caller-supplied scalar as proof that zero occurred and never increments a zero-completed counter.

## Proposed interface and complete object preservation

Both entries use three ordinary borrowed-view pairs, six machine argument words:

```text
prepare(envelope: readbuf128, current: readbuf122880,
        proposal: mutbuf524288) -> u64 protocol status

validate(envelope: readbuf128, current: readbuf122880,
         bundle: mutbuf1048576) -> u64 protocol status
```

The current context and envelope stay read-only. All declared roots must be backed by their complete legal allocations. The component does not extract their addresses, dereference configured physical-address scalars, access physical pages, alter the active context, or invoke an effectful hardware terminal.

The caller imports six existing complete exports:

| Import | Purpose |
|---|---|
| `native_default_task_domain_vm_request_prepare` | Run the complete existing request/current admission and phase-0 plan. |
| `native_disk_init_pmm_pages` | Use the original count, allocate, and release owner on the exact used metadata prefix. |
| `native_disk_init_anon_map` | Perform the original nonzero book transition on the private staged book. |
| `native_default_task_domain_owner_check` | Reconcile the entire staged metadata/book set at the original pre-count point. |
| `native_disk_init_anon_shadow` | Build the complete opposite private 4096-byte table from the original 5216-byte request. |
| `native_default_task_domain_vm_state_stage_check` | Recheck current state, next generation, complete staged owner, and every opposite-bank PTE. |

The direct domain-owner import is deliberate. The old `ac_owner_stage` occurs before the final PMM count and before shadow construction. Replacing it only with a final stage check would move this admission after those operations; calling stage check early would inspect a table that has not yet been built. This proposal preserves the reconciliation point and uses stage check as an additional final consistency test.

The original five-object request graph is retained whole. Add one caller and the entire original PMM-pages and anonymous-shadow objects. With two new exports, six imports, and one external invoke helper per import, the expected graph is **8 objects, 26 ABI records, 12 external rel32 sites, 15 exports, and 8576 metadata bytes**. These are authored inventory arithmetic, not a native observation. The original gate has object capacity 24 and record capacity 1024; 24 is not a record limit. All actual counts, symbols, metadata, text, and transitive export stacks still require the strict native builder.

The PMM source is `src/pmm_multi_arena.hepta`, not a nonexistent `disk_init_pmm_pages.hepta`. The existing build support adapts its v8 header and first export name only, with an inverse transform that restores the entire original body. All fourteen original functions and the whole compiled object must remain bound. The request graph already contains the complete original map object; it must be reused, not duplicated or sliced.

## Proposed private storage

The chosen extent is exactly 512 KiB. It is an ordinary external buffer, not a native stack reservation.

| Region | Offset | Bytes | End |
|---|---:|---:|---:|
| Outer protocol header | 0 | 256 | 256 |
| Complete original request plan | 256 | 127872 | 128128 |
| Private complete context copy | 128128 | 122880 | 251008 |
| Two complete PMM count records | 251008 | 128 | 251136 |
| 64 PMM transition records | 251136 | 270336 | 521472 |
| Required zero padding | 521472 | 2816 | 524288 |

Each 4224-byte transition row contains the exact 32-byte request, full 24-byte reply, an eight-byte zero extension of the actual u32 result, a 64-byte logical zero obligation, and the entire resulting 4096-byte metadata image. The first 64 bytes match the existing pool-pair `dp_transition` helper's request/reply/status geometry. The zero obligation is not the legacy zero request and cannot be passed to that terminal as an authorization.

The initial before-image is already preserved in the inner request plan at proposal bytes `[123488,127584)`. Later before-images are the preceding row's entire after-image. This stores every byte of the chain without duplicating each intermediate snapshot twice. Unused records and the final 2816 bytes are zero. A count record is request32 + reply24 + actual-u32-as-u64, exactly 64 bytes.

The allocation transition checker can retain the whole original `dp_transition` body with only exact name adaptations. For a release, the same checker can test the reverse relation: `transition(after_release, before_release, record64)`. A release must turn the selected used bit into a free bit and increase that arena's free word by one; in reverse these are precisely the old allocation invariant. The original request/reply positions, arena index, address alignment, complete 4096-byte preservation, and zero status requirements remain present. This is a design argument; the actual derived HIA and its byte binding are not yet authored or qualified.

The private context copy keeps the complete domain, initial pages, VFS prefix/tail, logical current owner/state, and selected bank. Only explicitly listed scratch, staged owner, and opposite-bank ranges may be changed. The new ABI must enumerate those exact ranges before source implementation. It must not call `ac_commit` on this context and then disguise that result as the actual current context.

## Ordinary operation order

The new source should keep short helper lifetimes, but must not move a fallible admission merely to reduce stack usage. All statuses and retained replies remain separate.

1. Check all public lengths before payload access. Clear the outer private proposal and call the unchanged complete request preparer into its fixed subview. A nonzero return is forwarded; outer READY remains zero. Any private inner effects are preserved and are not described as rollback.
2. After successful request admission, copy the complete current context. If the original request plan is RETURN_ONLY, produce an outer RETURN_ONLY result without PMM calls.
3. Copy the original current owner to the private staged owner. Invoke the original PMM count with request `[2,0,0,0]` on the exact metadata-used prefix. Require actual u32 0, full reply status 0, reply index UINT64_MAX, count equal to admitted current free, and full metadata preservation.
4. For mmap, require free >= admitted count before allocating. If insufficient, form a computed RETURN_ONLY/-ENOMEM plan without allocation or zero obligations. Otherwise use the original allocator once per required page, preserve each entire request/reply/metadata transition, and append a logical unresolved zero obligation. These are actual ordinary provider invocations in a future host campaign, but not actual physical zero operations.
5. For munmap, traverse the entire admitted slot range in order, skip holes, release only addresses from the admitted current book, and count actual releases. Do not count holes as freed pages or clip an out-of-range request that the original request owner refused.
6. For mprotect, do not allocate or release pages. Retain the original operation mapping: NONE -> 5, READ -> 3, WRITE/RW -> 4. Preserve the original full-u64 result rule, including the positive-prefix -ENOMEM case.
7. Form the exact map transition request. Operation 1 receives exactly 32+8*count bytes; operations 2–5 receive exactly 32. Require actual u32 0, full status 0, the exact next generation, and exact first/count.
8. Reconcile the complete staged owner with the selected domain. Only then check mprotect owner preservation and perform the final PMM count. Protection may change only the anonymous-book generation within the 4640-byte owner. Expected free is before-count for mmap, before+actual-releases for munmap, and unchanged for mprotect.
9. Form the original complete shadow request from the transition header, current book, staged book, and full selected bank. Invoke the unchanged shadow provider on the opposite private bank. Require u32/status 0 and the original positive, exact touched-count rule.
10. Run the complete domain VM stage checker. It confirms a consistent alternative state, not a physical transaction.
11. Store the planned result, free/count/generation and outcome, then write the new versioned marker last. This last write is a publication convention for a private byte record, not an atomic operation.

The original request owner already preserves policy-before-provider ordering, count==0 before generation exhaustion, full-u64 error values, partial mprotect -ENOMEM admission, and the complete current/domain/config snapshots. The next component must use that original object instead of duplicating its parser.

## Outcome and failure meanings

There are three proposed outcome kinds:

- **RETURN_ONLY:** the component has computed a result, including an errno, without claiming that a syscall was actually returned to CPL3.
- **PRIVATE_STAGE_ZERO_PENDING:** a nonempty mmap proposal contains a logically consistent staged owner/table and one unresolved physical zero obligation per allocated page.
- **PRIVATE_STAGE_NO_ZERO:** mprotect/munmap has a logically consistent private stage; it still needs physical publication and logical commit.

The fields `zero_completed_count`, `physical_publication_count`, `live_commit_count`, and `actual_syscall_completion_count` stay zero in every successful ordinary result. A scalar that says zero completed is not admitted.

The outer protocol status and planned Linux result are different. A successful computation may plan -ENOMEM, and a provider protocol refusal may leave partial private records while outer READY is zero. There is no claim that the entire proposal is unchanged on every late refusal. The original current and envelope remain unchanged.

The validator uses the first 512 KiB as the immutable proposal and the second 512 KiB as recomputation space. Shape, canonical header, and full envelope/current freshness failures preserve the entire bundle. After those checks it reruns the full preparer and compares every proposal byte, including unused rows and padding. A late mismatch may leave a complete READY recomputation workspace. Neither a stale prior READY nor a READY second half confers authorization after a nonzero validator return.

## The physical zero boundary remains separate

The original zero implementation has a kernel-tlb profile and six raw scalar arguments. Its actual checks include IF clear, CPU mode, full aligned/disjoint request/before/after roots, exact legacy request fields, valid metadata and allocation transition, and a real CR3/identity-map walk. Only after those checks does it perform 1024 physical u32 zero stores.

Its request fixes the transport window to `[12587008,67108864)`. A new selected-domain low/high pair must not be substituted for these old constants. The old transport proves a page transition within that substrate; it does not authenticate which task owns the selected domain. A future narrow coordinator may retain the whole old zero terminal, but must independently bind the selected domain and actual target, then construct the exact old request. The new logical obligation row is intentionally not such a request.

A full ordinary look-ahead proposal computes later allocations without having performed earlier zeros. To retain the original physical ordering in a future runtime, the live coordinator must:

1. Hold the real selected-task/domain/current transaction under the qualified serialization regime and bind the immutable proposal.
2. Reproduce the PMM transition for page i on separate private metadata and compare it to that complete proposal row.
3. Invoke the real zero terminal with the exact admitted before/after roots and selected physical page.
4. On any nonzero result, stop this physical transaction before allocating or zeroing page i+1 and before any physical publication.
5. Only after zero i succeeds retain it and continue. After all required zeros, reproduce and compare the remaining book/owner/count/shadow proposal, recheck freshness, then perform the separately qualified physical publish followed by logical commit.

This live replay is not implemented here. Its privileged import/profile, metadata composition, actual address mapping, task authority, non-reentrancy, exact four-stack analysis, and post-zero first-refusal behavior all remain pending. A host fixture that supplies a zero event or a normal scalar return would receive controlled-fixture credit only, never hardware credit.

The proposed ordinary component also must not treat its own early refusal as proof that the old privileged helper would have reached that same point before an earlier zero failed. That stronger equivalence requires the actual ordered replay above.

## Resource and qualification limits

The new proposal and validation workspace require real storage reservations. Their ordinary sizes do not prove that they fit the existing resident window. Every actual physical root must be excluded from the other task's context, tables, status mapping, copy windows, all four stacks, and complete native text. The initial domain's logical records do not authorize a second bootstrap grant or concurrent allocation from the same physical pages.

All fifteen complete exports in the proposed final graph must be measured with the unchanged 65536-byte standalone policy:

```text
required = 3 * (8 + complete_native_export_bound) + 4096
```

The root reported VM-state-only local bound 20328, requiring 65104 bytes with the external return slot. Its remaining 432 policy bytes are only 144 raw peak bytes. That result does not predict the new caller's bound and must not be used as its proof. Short-lived helpers are an implementation tool, not a reason to weaken an analyzer or drop reachable providers.

The next source checkpoint should therefore contain the complete ordinary conversion, exact helper derivations, explicit private writes, original full objects, and a strict all-export compile-only builder. The independent normal-buffer campaign should compare every proposal byte, partial refusal state, full provider reply, complete metadata chain, and readonly root. Physical zero/publish and normal guest syscall qualification remain later, distinct steps.
