# Default task pair: initial physical pool admission

**Status: authored, not compiled or executed.** This component constructs and verifies a bounded pair of initial allocator domains. No new component call, physical page access, task switch, or guest execution is claimed. The existing default-task authority's separate 7,827-call behavior result does not qualify this new source.

The public source is `src/default_task_pool_pair.hepta`; the complete byte contract is `compatibility/default-task-pool-pair-abi.json`. Both public entries use the released ordinary disjoint profile. The intended closed graph contains the new caller and the complete original discovery and page-allocation objects: three objects, six ABI records and two external calls under the unchanged capacity24 gate. These are authored expectations until the original native gate and final objects are actually reread.

## Why this boundary is required

The original default memory producer uses `disk_init_arena_pmm.hepta`, not the older parallel `disk_init_pmm.hepta`. Its claim and anonymous-ownership contracts describe one pool with six initial pages plus one anonymous ledger. The original VM configuration also fixes the global pool window, and usercopy invokes that exact ownership guard. Copying a pristine pool into a second context can claim the same physical pages twice. Adding another task's bits to an old ledger would violate the old exact-set contract.

This source preserves every old provider and guard. It creates a separately versioned record with two genuinely disjoint numeric physical windows and derives both domains from the same complete original boot snapshot. The current VM/usercopy chain does **not** accept the new record; a versioned consumer remains necessary. No old pool magic is written to disguise the new domain contract.

| Domain | Half-open physical window | Maximum pages | Maximum arenas | Metadata upper bound |
| --- | --- | ---: | ---: | ---: |
| 0 | 0x00c01000..0x02000000 | 5,119 | 32 | 3,003 bytes |
| 1 | 0x02000000..0x04000000 | 8,192 | 32 | 3,388 bytes |

The two arena limits apply independently. This does not claim that their union has at most 32 arenas. Each metadata allocation has 4,096 bytes of capacity, with its unused tail held at zero. Each domain must contain at least six available pages after the original firmware-map and module-reservation rules.

The original permanent reservation [0,0xc01000) remains present in both discovery requests. The second domain is selected by its actual low/high window, not by inventing a module or an extra reservation. All canonical map rows and module reservations are copied byte-for-byte from the admitted boot snapshot.

## Public roots and results

| Export | Exact arguments |
| --- | --- |
| native_default_task_pool_pair_init | boot: read16384, work: mut53504, pair: mut49408 |
| native_default_task_pool_pair_validate | boot: read16384, pair: read49408, work: mut53504 |

Both exports return a complete u64. Zero means that this ordinary component completed its bounded operation. Negative values are represented as their full two's-complement u64 values. A physical address in the record is only a numeric result until the complete kernel image binds the boot source, exclusive allocator ownership and actual backing.

The pair is 49,408 bytes: header256, complete boot snapshot16384, domain0 record16384 and domain1 record16384. The work root is 53,504 bytes: a complete candidate pair followed by one 4,096-byte before-allocation snapshot. These are caller-provided roots, not local stack arrays. Adding them to a future resident image still requires a new physical-layout proof; the old 0x5df000 kernel bound is not enlarged here.

The initial public pair must be entirely zero. Init checks all three exact lengths, the original current arena-PMM boot predicate and the complete zero public output before changing work. Shape/boot/busy refusals preserve all roots. After that preflight, work is private and may contain provider writes on refusal, while the public pair remains byte-for-byte unchanged.

Only after both domains and the joint exclusion check succeed does init copy pair bytes8..49407 and write the new HKDPAIR1 magic last. That final word is an ordinary publication convention under exclusive caller serialization. It is not an atomic transaction, a release fence, or evidence that a live page table or task exists. The caller must not expose partially written storage asynchronously.

## Exact domain record

Every domain record has the following fixed regions. The request's unused capacity and the final reserved tail stay zero.

| Relative offset | Bytes | Content |
| ---: | ---: | --- |
| 0 | 256 | Domain header, six frame addresses and six arena indices |
| 256 | 4,176 | Discovery request capacity |
| 4,432 | 32 | Sizing reply |
| 4,464 | 8 | Sizing u32 return, zero-extended |
| 4,472 | 32 | Initialization reply |
| 4,504 | 8 | Initialization u32 return, zero-extended |
| 4,512 | 32 | Count request |
| 4,544 | 24 | Before-claim count reply |
| 4,568 | 8 | Before-claim u32 return, zero-extended |
| 4,576 | 24 | After-claim count reply |
| 4,600 | 8 | After-claim u32 return, zero-extended |
| 4,608 | 384 | Six complete64-byte allocation records |
| 4,992 | 4,096 | Pristine metadata |
| 9,088 | 4,096 | Claimed metadata |
| 13,184 | 3,200 | Zero reserved tail |

Each allocation record contains request32, reply24 and the zero-extended original u32 return8. The request is [0,1,0,0]; the alignment argument is measured in pages. The six roles retain the original allocation order: code, stack, data0, data1, data2, data3. They do not include the separate legacy-copy physical pages, page tables, authority, stacks or supervisor status alias.

The header stores new HKDDOM01/version1, slot, low/high, exact metadata size, arena count, initial and remaining free counts, map/reservation counts, six-page count, metadata capacity and boot version. Offsets128..175 hold the six physical addresses;176..223 hold the corresponding arena indices;224..255 remain zero. The private stage/result words at112/120 identify the most recently attempted phase and its returned value. A failed phase can therefore leave diagnostic private data without publishing a usable pair.

## Unchanged provider path and complete transition checks

The two imported functions are the original whole objects:

- `src/pmm_multi_init.hepta` becomes `native_disk_init_pmm_discover` through the existing profile/export-name-only adaptation.
- `src/pmm_multi_arena.hepta` becomes `native_disk_init_pmm_pages` through the same established adaptation.

Their bodies and complete object hashes are pinned in the ABI. The intended object identities are bc3b888499baf36a8b9649594e2ef9858264ff88521c235d50400444ea247f3d and e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7 respectively, as retained in the original memory-start evidence. A future build must reproduce them; an arbitrary same-name provider is not admitted.

For each domain the caller performs sizing, initialization, a count, six allocations, and a final count. A successful export therefore makes four discovery calls and sixteen allocator calls, twenty original-provider entries in total. These are designed control-flow counts, not executed observations.

The discovery request is exactly64+24M+16R bytes with M canonical map rows and R=modules+1 reservations. Sizing receives the full4096 state capacity. Initialization receives **exactly** the checked returned metadata size. Both allocator counts and every allocation also receive exactly that size, because the original state parser requires its final table sentinel to equal the view length.

The caller checks the full u32 return separately from every complete reply. Initialization must reproduce all four sizing reply words. Counts require [0, expected_free, UINT64_MAX], including the final sentinel. High u32 return bits are stored before error translation and are never mistaken for success.

The pristine metadata is checked with the exact retained metadata validator, then additionally restricted to its own domain window. All its arenas must be free and their total must equal the original discovery reply. The complete4096 bytes, including its zero tail, are copied into separate current metadata before allocation.

Before each allocation the complete current4096 bytes are copied to the work snapshot. A successful allocation must name an in-range arena, an aligned page within that arena and a previously clear bit. The caller compares all4096 bytes after the call: only that one bit may become set and the corresponding eight-byte free count may decrease by one. Every other byte, including all table/header fields and unused capacity, must remain identical. The arena field at+24 is the reserved-prefix-page count, not a cursor; it is preserved.

After six allocations the complete metadata structure and geometry are checked again, the six frames and arena indices are validated and distinct, and the final free count must equal the original count minus six. The joint check binds both new domain headers, both half-open windows and every cross-domain frame pair. Since original discovery covers the complete eligible set in each fixed window, the record describes two nonoverlapping allocator domains rather than merely twelve different addresses.

First-fit selection remains the original allocator's behavior. The new caller does not replace that algorithm or claim an independent first-fit proof beyond preserving and binding the complete original object. Its transition check adds exact mutation and ownership checks around that object.

## Full replay and freshness

Validate checks all shapes, the same original boot predicate and the pair's magic/version/size/domain count. It then compares every byte of the stored boot16384 snapshot with the current boot input. A mismatch returns -EAGAIN before touching work. Header and earlier shape/boot refusals also preserve work.

After freshness admission it reconstructs the entire candidate through the same original two-provider graph and compares all49,408 pair bytes. This includes every request/reply/native return, both pristine and current metadata buffers, all unused request capacity, all reserved padding, every address/index and the complete boot snapshot. A late mismatch returns -EIO and may leave a complete READY candidate in private work; the nonzero return does not authorize that candidate as a new published result.

Replay is a deterministic verification operation over private buffers. It does not reserve physical pages a second time. Likewise, calling init with another fresh empty result cannot grant a second live owner of the same physical domain. A real bootstrap must authenticate one original boot result and grant this initializer exclusive, unique ownership before any other consumer can allocate from either domain.

## Refusal and execution boundaries

The public errors are -EINVAL for shapes, boot admission or original discovery input errors; -EBUSY for a nonzero init output; -EAGAIN for stale boot; -EIO for reply/metadata/transition/candidate inconsistencies; -ENOMEM for an unavailable or too-small domain or allocator exhaustion; and -E2BIG for discovery arena capacity. Provider error translation retains every original return and reply in private work.

The inherited boot predicate is copied from the current arena wrapper with definition/call-symbol renaming only. Four metadata/read helpers are likewise derived exactly from the retained anonymous-ownership source. The ABI records complete source identities and trimmed complete-function hashes. The old guards themselves are unchanged and are not weakened to accept the new record.

This component does not zero physical frames, write page tables, execute a privileged instruction, initialize two VFS states, authenticate CR3/TSS/GS/TLS, copy data to an actual user address, publish task authority, schedule, reclaim memory or complete default wait4/exit. A new consumer must replace the incompatible per-context admission contract explicitly while preserving the old provider and regression evidence.

Before any runtime use, prove both actual context122880 roots, both table sets, separate copy pages, the parent data-page supervisor alias, every immutable/executable segment and all protected roots disjoint from the four active stacks. Keep the old ac_config kernel-extent obligations visible; a scalar64MiB bound in the task configuration is insufficient.

Native qualification must retain the original capacity24 gate, complete source/object/text/metadata/relocation custody and a fresh bound for both exports. The standalone policy stays3×(8+C)+4096≤65536. A full image must separately retain boot65536, fault16384, syscall262144 and IRQ262144 with the same margin policy. No pending native or physical result is inferred from this authored source.
