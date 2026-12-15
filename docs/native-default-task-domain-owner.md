# Versioned ownership consumer for the paired initial pool

**Status: AUTHORED_UNCOMPILED.** This new ordinary HIA component has no native compile, ordinary entry or guest result yet. It consumes the new paired-pool domain records and changes none of the old claim, paging, anonymous-memory, VM or usercopy providers.

The upstream paired-pool source passed compile-only run 49456695197 / job 152243394863 at source 50d0e1db2e7ef2bebd3759b96257f81c3a5810ee: 3 objects / 6 records / 2 external relocations under cap24. Its largest complete export bound was validate C=19,320, required=62,080 under 65,536. This new consumer inherits neither that stack result nor behavior credit.

## Why a new consumer is required

Old um_pool_valid admits HKPMM001 and the full physical window; ac_config repeats that window and old pool/claim geometry. uc_owners invokes the old exact ownership guard. In addition, disk_init_user_paging.paging_claim_valid requires HKUSR001 and its full-window fields. A new domain cannot be relabelled as any of those old records, and another task's pages cannot be called anonymous pages of the first task.

The new consumer reads immutable HKDDOM01 directly. Slot0 remains [0xc01000,0x2000000); slot1 remains [0x2000000,0x4000000). Every admitted arena and owner must belong to its selected window. No physical page is allocated or accessed.

## Public interfaces

| Export | Exact roots | Result and writes |
| --- | --- | --- |
| native_default_task_domain_owner_init | read domain16,384; mut owner4,640 | Full-u64 status; initializes only the checked empty owner |
| native_default_task_domain_owner_check | read domain16,384; read owner4,640 | Full-u64 status; both roots unchanged |
| native_default_task_pair_owner_check | read pair49,408; read owner0 4,640; read owner1 4,640 | Ordered slot0/slot1 check; all roots unchanged |

The per-domain entries have four machine argument words; the joint check has six. Intended inventory is one object, three ABI records, zero imports/relocations and cap24, not yet measured.

Owner layout remains original PMM metadata4096 plus HKVM0001 book544. The book has magic, version1, nonzero full-u64 generation, capacity64 and 64 frame words. Zero denotes an empty anonymous slot.

Initialization checks both root shapes, the domain contract and every output byte for zero before writing. All refusals preserve the whole output. It copies the complete claimed metadata at domain[9088,13184), then writes book version1/generation1/capacity64 and its magic last. There is no fallible provider after the first write, no import, and no atomic or release publication claim.

Results are 0, -22 for shapes/header/request/book, -16 for a nonempty initialization output, or -5 for reply/metadata/ownership mismatch. The joint check returns the first selected-domain refusal unchanged.

## Exact ownership equality

The domain check binds slot/window, phase6, metadata sizing/counts, retained request header and prefix reservation, measure/init/count replies and complete zero-extended native returns. Six retained allocation packets must match their header addresses/indices, actual arena membership and occupied bits. Initial owners must be unique; each claimed arena free count must equal size minus the exact initial-owner count.

Pristine, claimed and current metadata use the original complete generic metadata algorithm and must retain identical geometry. All metadata capacity tails, unused request capacity, domain header tail and final domain tail are zero. Arena+24 is still the reserved-prefix page count, never a cursor.

All initial and anonymous owner bits must be present; each set is unique and the sets are disjoint. Each current arena free count must equal size minus the union count. Metadata's independently checked bitmap/free agreement then rules out hidden extra bits and missing owners. The old read-only book permits generation UINT64_MAX; mutating map operations must separately check headroom.

The joint entry binds pair ordinal0 to owner0 and ordinal1 to owner1. Their full arena geometries are confined to disjoint windows, so their current owner sets cannot overlap. Neither ordinal is a task identity.

## Provenance and publication boundary

A complete original pair must already have passed bound initialization and full validation against the current admitted boot16384. The domain is its protected exact subview, or a byte-identical private copy with the same binding. This consumer does not rerun discovery or first-fit allocation. Canonical memory-map/module payloads and the complete boot snapshot remain immutable prior provenance; only their structural count relationships are read here. This is not a replacement for upstream pair_validate or its full-source/object custody.

The caller must serialize initialization and bind each physical domain to exactly one live owner. Calling init again on another zero buffer can copy metadata, but cannot grant a second live allocation. Book generation is not a task incarnation. Numeric domain fields establish no CR3/TSS/GS origin or firmware authority.

The guard is valid only while the six initial pages and this domain's anonymous book are its complete allocator-consumer set. Other consumers need a separately extended owner contract. All roots must be stable, fully allocated and correctly disjoint; protected ownership must exclude concurrent/out-of-band changes.

Eighteen helper bodies are derived by exact function-definition and internal-call renames: eleven from the original anonymous-ownership source and seven from the paired-pool source. The ABI records complete source/Git/function identities. Fourteen new functions supply versioned header/record checks, exact claimed counts, publication and public routing. No old source is edited.

The ABI retains the upstream domain_record verbatim. Its nested native_calls_per_successful_export=20 describes the upstream paired-pool producer, not this consumer. All three new consumer exports have zero imports and execute zero original provider calls.

## Concrete next consumers and layout

The new per-domain guard can consume the same 4640-byte live/staged owner slices already used at context+4096 and context+12288. Original PMM pages, anonymous-book map and shadow-table computation interfaces remain candidates for whole-object reuse; this new source does not call them or qualify a privileged path.

A versioned context may retain its 122880-byte extent and VFS start+65600. The old pool/claim area [40960,65600) has 24640 bytes: a domain16384 can fit at [40960,57344), leaving 8256 bytes for a separately specified paging packet and scratch. This is a relative-layout feasibility result, not a physical address assignment or an implemented constructor.

The next changes must be separate sources/contracts:

- A new paging request/claim predicate and table constructor must consume the new domain. Its role order is code, stack, data0..data3; the old HKUSR001 layout is stack then code. No reinterpretation is authorized.
- New ac_config/ac_state and VM coordination must bind domain bytes/window and the actual new context offsets, use this owner guard and the domain's exact used metadata, and preserve the original provider semantics.
- New usercopy planning must replace the embedded old ac_config/paging_claim_valid/uc_owners contracts without relaxing them. Privileged copy and map publication require their own complete source/interface and hardware binding.
- Both complete contexts, original VFS tails, separate copy windows8192, page tables, parent status alias, four stacks and all loaded text need an actual nonoverlap/mapping proof. No C1 address is invented here.
- Protected current-task, cleanup, continuation and selected-frame return wiring remains a later actual runtime obligation.

There is no default mmap/wait4/exit, task activation, resource reclamation or full Linux completion from this component.

## Required ordinary qualification

A future strict builder must double-compile the new source with the unchanged released disjoint compiler, use original cap24, bind complete text/records and measure all three complete export call graphs. The fixed standalone rule is 3*(8+C)+4096 <=65536. No old helper or upstream standalone measurement substitutes for the new complete graph. A future full image retains boot65536/fault16384/syscall262144/IRQ262144 with the same policy.

Only fully allocated ordinary buffers are proposed for tests. Independent byte/set expectations should cover zero-owner initialization, exact second-call busy refusal, both domain boundaries, six-owner/anonymous overlap, duplicate or other-domain owners, substituted and extra occupied bits, full capacity tails, all reply widths, nonzero maximum book generation, and full before/after roots plus guards. Raw frame addresses remain data; no physical address is dereferenced.

The authoring text check found 32 functions, 239 blocks, maximum14 block parameters and no local SSA/call/edge/effect mismatch. It did not run Python, a compiler, an ELF decoder, a subject function or a guest. All behavior and native qualification remain pending.
