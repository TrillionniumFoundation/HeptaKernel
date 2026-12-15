# Ordinary domain VM transition proposals

## Status and boundary

This component is **AUTHORED_UNQUALIFIED**. The complete HIA source is `src/default_task_domain_vm_transition.hepta`, 80,167 bytes, SHA256 `05cbba4ca28d14fcbe21789a268e05286e8d59b02aeaa2a09def256fca6ecaae`, saved in source checkpoint `5ffb949cb41a4b6f8d3e46ebb758dc4de36554bf`. The ABI binds that exact source, twelve complete helper derivations, the whole original providers, and every new function body. This authoring step executed no HIA compiler, native gate, subject export, privileged provider, or guest, and moved no ref.

The module performs a complete **ordinary conditional proposal** for the next domain-aware anonymous-memory transition. It uses the original current/request admission, original PMM count/allocation/release owner, original anonymous-book transition, complete selected-domain owner reconciliation, original shadow-table construction, and final complete VM stage consistency check. It also independently recomputes and compares the entire proposal.

It does not clear physical pages, publish a page table, commit a live owner, update a real syscall return frame, or establish physical task/domain authority. Every successful output keeps zero-completed, physical-publication, live-commit, and actual-syscall-completion counters at zero. The existing default runtime and all old guards are unchanged.

This separation is necessary because the original privileged `ac_allocate` performs **allocate page i → real zero page i → retain its address → allocate page i+1**. The new ordinary component computes a private look-ahead resource plan with unresolved zero obligations. It does not claim that removing `ac_zero` preserved the original physical execution or failure order.

## Map path restructuring after the complete R2 failure

Root reported the third complete transition static build for the 79,802-byte R2 source: all 44 object compiles, eight original gates, eight objects and fifteen complete export analyses finished. Thirteen retained exports passed. Transition prepare had C=20,952 and required 66,976 bytes; validate had C=20,984 and required 67,072 bytes. Both failed the unchanged policy `3 * (C + 8) + 4096 <= 65536`. The complete source-to-native call-order map placed the original anonymous-map provider on the critical path. These are root-reported predecessor measurements, not measurements of this candidate.

The new source changes only `vt_map` and adds two private helpers. All seventy other R2 functions remain byte-identical, including both public entries, all twelve exact inherited helpers, `vt_map_run`, `vt_transition_exact`, and all phase/error guards. The complete original providers, seven static import sites, eight-object graph, 26 records, 14 relocations, fifteen exports and 8,576 metadata bytes remain required.

| Original fragment | Exact bytes, excluding a final function newline | New location |
|---|---:|---|
| Request words and complete 32-byte reply clearing, through its loan end | 862 | `vt_map_prepare` |
| Borrow private context at offset 128128 with length 122880, original `vt_map_run` call, loan end | 189 | `vt_map` |
| Status recording, complete return/reply checks, original branches and function end | 1254 | `vt_map_finish` |

The preparation helper returns the original reply-clear result, which remains ignored. Its frame is no longer suspended while the map provider runs. The coordinator preserves the original context borrow, provider wrapper call and loan end verbatim. It then passes the actual u32 provider return to the finish helper. The suffix changes only the identifier `v23` to that explicit `status` parameter. The result is still zero-extended and recorded at offset 137232 before the same checks: actual u32 zero, reply status zero, and complete u64 value/first/length equality. The original zero or full-u64 -EIO is preserved. No reply, snapshot, padding, late private write, error priority or loan end is removed.

The ABI retains the complete 2,394-byte old `vt_map` body and exact identities for the seventy preserved bodies and two additions. The strict builder removes only those two additions, restores only that old body, and requires the entire reconstructed 79,802-byte source to match its exact SHA256 and Git blob. Forward reconstruction must recover all 80,167 candidate bytes. The unchanged historical PMM proof then consumes that complete R2 source and its own saved inventory before reconstructing the c14e predecessor. The R3 source, R2 PMM restructuring, and older returned-phase proof therefore retain separate identities.

This candidate has no measured C, compiled object identity or behavior qualification. All eight behavior pins remain PENDING. The complete fifteen-export analysis must run again: removing one suspended frame does not establish the longest remaining path or fixed-stack acceptance. Zero-completed, physical-publication, live-commit and actual-syscall-completion fields remain zero. Resident fit, real ownership, physical zeroing and publication remain OPEN.

## Historical PMM path restructuring after the complete c14e failure

Root reported another complete fixed-source static failure for the c14e transition with the current state63bff and requestff00 references, labeled efcb. All 44 object compiles, eight original gates, eight complete objects and fifteen export analyses finished. Thirteen retained exports passed; transition prepare had C=22,136 and required 70,528 bytes, and validate had C=22,168 and required 70,624 bytes. Those are predecessor failures under the unchanged 65,536-byte capacity and formula `3 * (C + 8) + 4096`. The root's complete analysis identified the original PMM-pages export on the longest path. This author has not executed or independently remeasured that build.

The 047bd source contains 71 functions: 62 complete c14e bodies remain identical, four bodies change, and five private helpers are added. All twelve original derivations, six imports, seven static import sites, seven complete provider objects, eight-object graph, 26 records, 14 relocations, fifteen exports and 8,576 metadata bytes remain required. The previous 66-function source remains independently identified; no old source, model or native qualification is reassigned.

The four changes are narrowly specified:

1. Each public export keeps its complete shape/preflight, clearing, request borrow/call/loan-end and later publication/comparison sequence. After the returned conversion prefix it calls a returned before-count phase and then a returned operation phase. The original status is forwarded on earlier failure. RETURN_ONLY skips both phases. These new gates read the outcome word and do not write payload.
2. `vt_convert_prefix` retains the whole request-header, outcome-kind, nonempty-bounds and staged-owner prefix. It returns after that prefix, before the original before-count and allocation/release operation. The original query's nonzero result still becomes full-u64 -EIO. The operation's full-u64 refusal and its successful outcome-word read are preserved.
3. `vt_step` retains its original op<=1 guard. It calls `vt_step_prepare`, then the unchanged `vt_pmm_invoke`, then `vt_step_finish`.
4. The 966-byte pre-call fragment moves verbatim into `vt_step_prepare`: complete 4,096-byte before-metadata copy, both loan ends, all four request words, and the attempt counter. The 1,664-byte post-call fragment moves verbatim into `vt_step_finish`: complete after-metadata recording **before** protocol refusal, original u32 result and full reply checks, exact bit/free transition, accepted counter, and pending-zero or release bookkeeping. The original u32 is passed directly; it is not replaced by a derived status.

Each PMM step therefore retains its original private byte effects and failure ordering. The preparation helper has returned before the PMM provider runs. The post-call helper starts only after the provider returns. No step, row, metadata record, provider or guard is omitted. In particular, after-record capture on a provider failure is retained; the candidate does not assert rollback of private proposal bytes.

The ABI stores the four complete c14e bodies and exact identities for the five additions and 62 retained bodies. The builder removes only the five specified added functions, restores only those four bodies, and requires the entire reconstructed 77,776-byte source to equal SHA256 c14e79a72ca14b6ea1e0521d808a963884e699e81068ecc53a0a6135595dee87. The forward transformation must reconstruct every byte of that R2 source. The historical `stack_restructuring` and `current_dependency_synchronization.transition_source` records are checked against its reconstructed c14e predecessor. The current builder first reconstructs the complete R2 input through `transition_map_path_restructuring`, then applies this preserved `transition_pmm_path_restructuring` proof. Neither historical function inventory is relabeled as the current inventory.

The R2 source later failed the complete static analysis with the values recorded in the map-path section above. That failure remains attributed to the original R2 bytes. All fifteen paths of the present R3 candidate must be reanalyzed; it has no measured C, object hash, compile PASS or ordinary behavior PASS. The eight behavior pins remain PENDING. An estimated reduction in suspended caller frames is not proof that another path fits. Zero-completed, physical-publication, live-commit and syscall-completion fields stay zero; this source change does not close resident fit or the original allocate→physical zero→retain execution order.

## Historical returned-phase stack restructuring

Root reported the actual complete fe3f local static failure after all eight objects and all fifteen exports were analyzed. Prepare had C=23,704 and required75,232; validate had C=24,632 and required78,016. Thirteen retained exports passed. The original results remain failures. This author did not rerun that build or execute this new source.

The retained request prepare had C=20,008 in the same graph. The fixed policy permits C≤20,472. The released compiler reserves at least608 bytes for an internal function before additional saved-register, call and export-wrapper costs. Caller-only flattening above that unchanged request object therefore cannot pass even a conservative lower bound. Full fixed compiler sources and arithmetic are archived in `validation/default-task-domain-vm-transition-stack-lower-bound-20261215/`, commit304a719f3155aeee517989101ab56c79ba3e00ed. Root separately assigned equivalent request and state reductions; the finding grants no permission to enlarge a budget or drop a provider.

The c14e predecessor changed sequencing while preserving public roots and outcomes, all six imports, and every byte of the twelve inherited helpers. Forty-seven complete prior function bodies are identical. The removed original private functions are `vt_prepare`, `vt_request`, `vt_complete`, `vt_stage_check` and `vt_recompute`; their operations remain in public sequencing and bounded phase helpers. The intermediate416cb source is retained without a PASS claim. Its extra `vt_begin_at` frame is removed in this second step.

The complete original request borrow/call/end appears directly in each c14e public body and remains unchanged in the 047bd candidate. Preparation first passes all lengths, clears the whole work view, then borrows proposal[256,128128). Validation first passes lengths, original header and full freshness checks, clears only bundle[524288,1048576), then borrows bundle[524544,652416). Both request views are exactly127872 bytes at work-relative256. The clearing helper has already returned; the request loan ends before every later phase. There is one dynamic request invocation per admitted entry, two static call sites in the caller, and no extra request invocation. That historical change increased the caller's real relocation count by one; the 047bd PMM restructuring does not change it again. Records, exports and metadata extents remain the same.

Each entry carries full-u64 status through returned phases. The only work bases are internal usize constants0 and524288, not public scalar parameters. Every work loan has length524288 and ends within its block. Existing mutable/read-only sibling views inside the work view retain original literal offsets. No nonliteral sibling-disjointness exception is requested.

The phases retain this order:

1. Check all lengths; validation also checks the original header and both complete readonly snapshots.
2. Clear the selected complete proposal and call the entire original request prepare once.
3. On request success, copy all122880 current bytes, clear the original diagnostic80 bytes, seed the header, then execute the unchanged conversion prefix, before-count and operation.
4. For a continuing non-RETURN_ONLY plan, run original map, complete owner reconciliation, final PMM count, shadow and complete state stage-check.
5. Run all original resource-count checks, write original final fields, synchronize observations, and write outer magic last.
6. Validation compares every524288 byte against the first half.

Conversion and completion helpers forward incoming nonzero status without work access. The original request status is separately retained: request refusal skips context copy and final observation; a later refusal still performs the original observation writes. No private effect is rolled back. RETURN_ONLY skips all remaining providers. Additional reads of outer outcome16 cannot introduce a refusal or mutation: on the exclusive non-RETURN_ONLY path this word remains zero until final fields. Original mutating providers receive bounded views outside the outer256-byte header.

The complete stage-check borrow/call/end/diagnostic/status sequence is preserved by exact identifier substitution. Both readonly child loans end before the full-u64 diagnostic store; the containing work loan ends before branching. The resource-count/final-field and observation/status/magic tails have complete mechanical forward equalities. Non-provider tail helpers group only finish/publication/full-compare work after all expensive providers have returned. Input preservation, all PMM metadata records, pending-zero obligations and zero-completed/publication/commit counters remain unchanged.

The fixed compiler frame formula projects reserved public-body frames928 and960 and stage-body frame944 for this source. These are not complete export bounds, omit complete caller/provider debts and predict no PASS. All fifteen final export paths still require actual native analysis. Root owns synchronization of the independently reduced request/state identities, builder bindings, workflows and models. All eight behavior object pins remain PENDING. Resident fit, physical zero, hardware authority, publication and live commit remain unqualified.

## Historical request dependency revision

The historical f37 dependency revision preserved the f96f67010828c8d5c333d931869723dfae08f843 transition bytes. The later returned-phase restructuring changed the caller as described above. This retained historical record pinned the complete request caller and its strict builder to source candidate bed2a3866fc2cdb3492c8a151a2f79ae2524f94a, with author review ea384ae5e31d5633f795ab9ece434351a5938c5c. The request source is 22,688 bytes, SHA256 a48d77d22c3bc8e250e5a54f2fd1b0866ae83a3f2be9365e0900501a378b2614; its ABI SHA256 is f383bacab745e3d9f9182ffbde82613427bb59be959b24fd3c00775f032d510a.

That request change preserves both public ABIs and ordinary byte outcomes. It moves the actual complete current admission out of heavy private materialization frames and folds only the sole bounded recompute wrapper into the existing validator continuation. Every admitted public path still makes the real current check once, after its original shape and freshness checks and before the original policy or writes. All six request helper bodies derived into this transition module remain byte-identical; their source-file identities and refs were refreshed without changing any transition instruction in that historical update. The current caller restructuring preserves all six bodies and all twelve exact inherited helpers.

The preceding request source failed its real complete-stack qualification: prepare C=21,192 required 67,696 and validate C=22,120 required 70,480 in run 49479035237/job 152317679676. The first reduction at 9ec4739d72aa1a2f7bf71f12f9d19fbb11808990 passed prepare at C=20,008 but failed validate at C=20,504 / required 65,632. Root then completed the full local static build of bed2: all 11 request-graph exports passed, prepare C=20,008 / required 64,144, validate C=20,024 / required 64,192, and maximum state init C=20,328 / required 65,104. All four original provider hashes remained unchanged. That separate build had zero subject/guest entries and zero new producer bootstraps. These request-reference measurements do not qualify the complete transition graph. The subsequent original fe3f full-graph local build actually failed its fixed stack check; the newly restructured graph has not been compiled. Reference success, full 15-export stack acceptance and later behavior must be established against the new source; old model results and failed native output keep their old identity. The fixed 65,536 / factor 3 / reserve 4,096 / CALL 8 policy, complete provider inventory and original gate remain unchanged.

The historical f37 ABI separated584 integer and9 boolean constants,593 total. The historical returned-phase source has597 integer constants and10 boolean constants,607 total, checked from exact lexical text. The present R3 inventory has603 integer and10 Boolean constants,613 total. This is authoring inventory, not compiler or behavior qualification.

## Current request and state dependency synchronization

The a74 dependency-only predecessor kept all 77,776 transition HIA bytes equal to e9d159 and e561fb8; its full record is retained as historical source binding. It adopts request package ff00c42ada2562968566d5d9471f7334d44a0d3b and state package 63bff1f081bc382377c802db3092269a0fcb4220. Their complete source, ABI, source document, strict builder, compile workflow and compile document are each pinned by size, SHA256 and Git blob in the new current-dependency record; all twelve files enter the builder source closure.

| Current input | Bytes | SHA256 |
|---|---:|---|
| Request HIA | 22785 | 26fd1b1e19864d0262eddaaea506e634882ee8edc1236e4f98af7952f97cb3d9 |
| Request ABI | 65599 | d985e3e309de22f02c6702199296deaac8ecad8278be5523bfd59a3b1795431a |
| Request builder | 69817 | c0777908744688406260ea56cfebc6f008748792454f73516143e124effdd541 |
| State HIA | 49989 | 087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e |
| State ABI | 77854 | ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214 |
| State builder | 56043 | 49c246689599c7ca2521ca03c1ad341934596e3fa1cc38f55da9cd4897445913 |

The current request contains 30 functions: 28 complete prior functions remain, its two public entries contain their original config borrow/state-check/end sequence directly, and the former private wrapper is removed. Both admitted public paths still call the complete state provider exactly once. Its historical 31-function source is reconstructed and checked separately; the prior 24/3/4/1 reduction proof remains intact.

The current state contains 34 functions. Its 28 preserved complete functions include all fourteen inherited helpers and the entire fourteen-function init closure. Current and staged owner borrow/call/end sequences retain their original order; current admission, generation headroom, staged ownership, next-generation equality and all 512 opposite-bank PTEs remain required. The original paging and owner objects remain whole.

Fresh reference preservation means exact equality between final objects and independently recompiled complete references at these current identities. It does not mean the new request or state object equals its historical f37, bed2 or e280 object. The ABI retains all historical SHA values, observations and transformation evidence under their original identities. No prior native or model result is reassigned.

This synchronization changes no transition instruction or ordinary byte contract. The original 44 object compilations, eight native gates, fifteen complete export checks and fixed 65536 / factor3 / reserve4096 / CALL8 remain mandatory. All new object hashes and numeric complete bounds remain unmeasured; all eight behavior pins remain PENDING. Physical zero, publication, live commit, runtime fit and actual syscall completion remain unqualified.

## Interface

Both exports use the original ordinary disjoint borrowed-view profile. There are no privileged imports, pointer extraction operations, raw-address loads, or hardware instructions.

| Export | Inputs | Result |
|---|---|---|
| `native_default_task_domain_vm_transition_prepare` | read-only envelope128, read-only current122880, exclusive mutable proposal524288 | Full u64 protocol status |
| `native_default_task_domain_vm_transition_validate` | read-only envelope128, read-only current122880, exclusive mutable bundle1048576 | Full u64 protocol status |

Each signature has six machine argument words. All exact public lengths are checked before payload access. Every declared extent must have a complete real allocation; the contract does not permit lying about a buffer's accessible length. The mutable root must be exclusive of both read-only roots. Configured physical addresses remain ordinary numeric data and are never dereferenced.

The envelope is exactly the existing request envelope: the original 64-byte paging/domain configuration followed by the 64-byte syscall request. The original request provider owns low-32-bit syscall-number normalization; all other fields retain their original full-u64 rules. The current context is the complete 122880-byte versioned domain context, including its VFS area and tail, rather than just a 40960-byte VM prefix.

The first export returns 0 when it has constructed a complete conditional byte proposal. That does not mean a syscall returned 0. Its separately stored planned Linux result can be negative, including the already-supported partial mprotect -ENOMEM case.

## Complete original graph

The current source inventory requires 8 whole objects, 26 ABI records, 14 external call sites, 15 complete exports and 8576 metadata bytes. It uses the exact state63bff and requestff00 packages listed below. The transition caller has 7 sites, the request caller has 3, state has 3 and paging has 1; every remaining object has no imports. Native objects, relocations and complete stack paths must be confirmed by the full new build. No source-derived count is a measured compiler result.

| Object | Records | External calls | Exports | Metadata bytes |
|---|---:|---:|---:|---:|
| New transition caller | 8 | 7 | 2 | 2592 |
| Current complete request caller | 4 | 3 | 2 | 1312 |
| Original complete VM-state caller | 5 | 3 | 3 | 1632 |
| Original complete paging caller | 3 | 1 | 2 | 992 |
| Original complete domain owner | 3 | 0 | 3 | 992 |
| Original complete anonymous map | 1 | 0 | 1 | 352 |
| Original complete PMM pages | 1 | 0 | 1 | 352 |
| Original complete anonymous shadow | 1 | 0 | 1 | 352 |

The five-object request graph at the current declared source revisions is preserved whole. No unused export or unreachable provider helper is removed to reduce an inventory or stack bound. The original cap24 gate remains unchanged: its object capacity is 24 and its record capacity is 1024.

The new caller imports six exports:

- `native_default_task_domain_vm_request_prepare`
- `native_disk_init_pmm_pages`
- `native_disk_init_anon_map`
- `native_default_task_domain_owner_check`
- `native_disk_init_anon_shadow`
- `native_default_task_domain_vm_state_stage_check`

The direct owner import preserves the original reconciliation point before final count and shadow. A final stage check alone cannot replace this ordering. Stage check is an additional consistency check after the complete shadow is available.

PMM pages comes from the entire `src/pmm_multi_arena.hepta`, SHA256 `d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c`. The original build-support adaptation changes only its profile header, adds the explicit export, and renames the first function. The 64,639-byte adapted source has SHA256 `92e3be9e0cb4244aef5840b6f66bb95f7f7da31bc2e422e1801103f9d342976c`; its inverse restores every original body byte. All fourteen original PMM functions remain present. There is no invented `disk_init_pmm_pages.hepta` source.

The whole map and shadow sources remain `disk_init_anon_map.hepta` and `disk_init_anon_shadow.hepta`, not reimplemented fragments. Native object hashes must come from fresh released-compiler references. The ABI deliberately leaves unmeasured object hashes null.

## Proposal layout

The proposal is exactly 524288 bytes. These bytes are supplied by the caller in an ordinary buffer; they are not added to a native stack reservation.

| Region | Start | Bytes | End |
|---|---:|---:|---:|
| New header | 0 | 256 | 256 |
| Complete original request plan | 256 | 127872 | 128128 |
| Complete private context copy | 128128 | 122880 | 251008 |
| Two PMM count records | 251008 | 128 | 251136 |
| Up to 64 PMM transition records | 251136 | 270336 | 521472 |
| Required zero padding | 521472 | 2816 | 524288 |

The entire original request plan is retained without rewriting its kind or result. Its original envelope snapshot is at proposal offset384, its complete current snapshot at512, and its initial owner metadata at123488. An outer RETURN_ONLY caused by PMM capacity failure can therefore coexist with an unchanged inner NEXT_PMM_PREPARATION result. They describe two distinct stages.

The new header contains 32 full-u64 words:

| Offset | Meaning |
|---:|---|
| 0 | `HKDVTP01` magic, exact u64 3544421229895371592 |
| 8 | Version1 |
| 16 | Outcome1/2/3 |
| 24 | Planned full-u64 Linux result |
| 32 | Normalized syscall number |
| 40 / 48 | First slot / requested slot count |
| 56 / 64 | Current generation / planned next generation |
| 72 / 80 / 88 | Exact metadata used / arena count / domain slot |
| 96 / 104 | Free before / planned free after |
| 112 / 120 | Attempted / accepted ordinary PMM steps |
| 128 | Unresolved zero-obligation count |
| 136 / 144 / 152 / 160 | Zero completed / physical publications / live commits / actual syscall completions; all remain zero |
| 168 | Actual map u32, zero-extended |
| 176 | Actual owner full-u64 status |
| 184 | Actual shadow u32, zero-extended |
| 192 | Actual stage-check full-u64 status |
| 200 | Shadow touched count |
| 208 | Planned anonymous-owner count |
| 216 | Map transition operation |
| 224 | Actual ordinary PMM count-call count0/1/2 within the plan |
| 232 | Conditional-only marker1 |
| 240 | Extent524288 |
| 248 | Reserved zero |

These counters describe eventual ordinary component/provider execution once qualified. They do not assert that any such execution occurred during this source-only authoring step.

The magic is written last after successful conversion and diagnostic synchronization. This is not an atomic-publication claim. A nonzero protocol result grants no authority through an old or partial READY record.

### Count records

Each 64-byte count record is request32 + complete reply24 + actual-u32-as-u64. The original query is exactly `[2,0,0,0]`. A successful query requires:

- Actual u32 return0.
- Full-u64 reply status0.
- The exact expected free count.
- Full-u64 index UINT64_MAX.
- Byte-for-byte preservation of all4096 metadata bytes, including the unused tail.

The first record is before conversion; the second is after it. A RETURN_ONLY request makes no count call. A PMM-capacity RETURN_ONLY keeps its first record and leaves the second zero.

### Per-step records

Each 4224-byte row is:

| Relative start | Bytes | Contents |
|---:|---:|---|
| 0 | 32 | Exact PMM request |
| 32 | 24 | Entire actual reply |
| 56 | 8 | Actual u32 return, zero-extended |
| 64 | 64 | Logical zero obligation, or all zeros for release |
| 128 | 4096 | Entire resulting metadata image |

The first before-image is the complete immutable metadata at proposal `[123488,127584)`. Every later before-image is the immediately preceding row's full after-image. The mutable staged metadata is copied to the private before-image before each invocation; no other metadata write occurs between accepted steps. The first PMM count also verifies that the initial metadata did not change. Thus the complete source path and independent full recomputation bind every step's before and after images without storing each intermediate snapshot twice.

Even a failed PMM attempt retains its entire actual after-image before the component reports the protocol refusal. Later rows remain zero because the loop stops. Attempted and accepted counters remain distinct.

Allocation and release both use the complete original `dp_transition` helper, with exact identifier substitutions only. Allocation checks `transition(before,after,row)`. Release checks `transition(after_release,before_release,row)`, after independently requiring the original returned address to equal the requested current-book page. The inverse verifies the used bit and free-word change, selected arena/address, and preservation of every other byte of the entire4096 metadata image.

A logical zero obligation has version1, physical-page number, arena index, metadata-used length, selected-domain low/high bounds, allocation ordinal, and required1. It is written only after the ordinary allocator's protocol and full transition checks succeed. It is neither the legacy privileged zero request nor a completion receipt.

## Exact private context effects

The private context begins as a copy of every current-context byte. The original read-only current root never changes.

The new module immediately clears relative bytes `[9072,9152)`, ten diagnostic words. On admitted nonempty operations, it copies the complete current4640 owner at4096 into the private staged owner at12288. Subsequent effects are limited to:

- Map reply448..480.
- Shadow reply736..752.
- Diagnostics9072..9152.
- Transition header9280..9312.
- The used mmap address-vector prefix beginning9312, at most512 bytes.
- Staged owner12288..16928.
- Complete before-metadata20480..24576.
- Complete shadow request24576..29792.
- The single opposite4096-byte bank, selected from32768 and36864.

The selected live bank is preserved. The complete current configuration/state0..384, live owner4096..8736, domain record40960..57344, and entire tail40960..122880 remain equal to the original current bytes. This includes the VFS start65600 and the rest of the full context.

The legacy PMM packet480..536, physical publisher packet544..672, and physical zero packet672..736 are not used or rewritten. New PMM requests/replies are stored in the external proposal records. Leaving an old zero packet unchanged is not evidence that a zero occurred.

All unlisted private-context bytes are preserved. The validator compares every byte of this complete copy rather than checking only the VM prefix or a few status words.

## Request and resource conversion

Public shape failures preserve every root. Once shapes pass, the source clears the entire private proposal and invokes the complete pinned request preparer. If that provider refuses, the exact full-u64 result is returned, outer magic stays zero, and any private inner effects already performed remain. This contract intentionally does not promise that a late refusal restores previous private bytes.

After successful original request preparation, the caller copies the complete current context and seeds the header. An original RETURN_ONLY result is retained without any PMM invocation. The planned next generation is zero for such an outcome; no resource conversion is implied.

For NEXT_PMM_PREPARATION, explicit bounds precede dynamic row or slot access: first<64, 1<=count<=64-first, 1<=generation<UINT64_MAX, metadata used105..4096, arenas1..32, and domain slot0..1. The original request owner has already handled its real policy and generation-error precedence; these additional internal checks protect the conversion's bounded indexing.

The staged owner is then copied and queried through the original PMM. The PMM receives exactly the metadata-used prefix, never an arbitrary full4096 extent when the sentinel says less. The original `ac_pmm_exact` body is retained with name substitutions, including its arena-count and used-range checks.

### mmap

The original admitted runtime subset remains unchanged: its policy was enforced by the original request owner, including prot3 and flags34. Before any allocation the free count must cover the whole requested count.

Insufficient free space yields outer RETURN_ONLY with planned full-u64 -ENOMEM. The inner request plan is not rewritten; no allocation or zero obligation exists. The actual private staged-owner copy and first count record remain, accurately describing this phase.

Otherwise each ordinary PMM request is `[0,1,0,0]`, where1 means alignment in pages. The source records the complete native result and metadata transition. After successful ordinary checks it records a zero obligation and retains the page address in the private map vector. This retention is **conditional**, because physical zero has not happened.

At most64 rows are invoked. The loop bound is checked before calculating an offset or borrowing a row. With index<=63 and stride4224, the last complete row ends at521472 inside the proposal. The address vector ends no later than9824 inside the private context.

### munmap

The caller visits the entire original admitted first/count interval in ascending slot order. It reads the immutable current book and skips zero owners. It invokes release only for real owned pages, with request `[1,physical_page,0,0]`.

The full reply address must equal that exact current-book page. The inverse full-metadata transition must pass. It increments free space by the number of actual accepted releases, not the width of the range. The addition must not wrap and must not exceed the domain's initial free count.

Holes do not create records, zero obligations, or fabricated releases. An out-of-window request has already been refused by the original request owner; this caller never clips it. Complete current-book uniqueness and ownership remain the responsibility of the preserved full admission objects.

### mprotect

No PMM allocation or release is performed. Protection0 selects transition operation5, protection1 operation3, and protection2 or3 operation4, matching the original wrapper. The planned value must remain full-u640 or the original -ENOMEM nonempty-prefix value.

After the original book transition, every byte of the4640-byte owner must remain unchanged except the single anonymous-book generation word at relative4112. PMM metadata and page ownership cannot change under a protection request.

A private stage with planned -ENOMEM is not RETURN_ONLY when an admitted prefix must change. Its stage outcome retains that negative value. A future physical integration must not skip the prefix update merely because the planned Linux result is negative.

## Book, ownership, count, and shadow ordering

The caller forms the original map transition header from operation, first, count, and current generation. Operation1 borrows exactly32+8*count bytes; operations2–5 borrow exactly32. The original `ac_transition_exact` body is preserved with exact names.

After the whole map provider returns, both its actual u32 and full reply status must be zero. Its next generation, first, and count must exactly match the admitted request. The staged book remains in the private context.

The next call is the complete selected-domain owner check. This is before final count and before shadow, matching the original reconciliation order. The full original owner status is recorded. A nonzero owner result becomes protocol EIO, with actual private effects retained.

After any mprotect preservation check, the second PMM count must report the exact expected free value with UINT64_MAX index, status0 and u32=0, while preserving every metadata byte.

The complete original shadow request is then built from:

1. The32-byte transition header.
2. The entire current544-byte book.
3. The entire staged544-byte book.
4. The full selected4096-byte table.

The whole original shadow provider writes only the opposite private table. Its complete16-byte reply and actual u32 are preserved. The touched count must be positive and equal to allocated count for mmap, actual released count for munmap, or admitted prefix count for mprotect.

Only then does the caller invoke `native_default_task_domain_vm_state_stage_check` using the original full config64 and private context122880. That provider rechecks complete current admission, selected domain, next staged generation, staged owner, and every one of the opposite512 table entries. Its full status is retained. It grants consistency only, not zero or commit authority.

Final counters must agree with the completed ordinary work. mmap attempts=accepted=zero obligations=count, with zero releases. munmap attempts=accepted=releases<=count, with no zero obligations. mprotect has no PMM step or zero obligation and leaves free space unchanged. Both count records must have been executed for a stage outcome.

The caller stores the planned live count and outcome, synchronizes diagnostics to the outer header even on a late refusal, and writes magic only after all success checks.

## Outcome meanings and retained refusals

| Outcome | Meaning | Physical action completed |
|---|---|---|
| 1 RETURN_ONLY | A computed Linux value with no planned owner/table conversion | None |
| 2 PRIVATE_STAGE_ZERO_PENDING | Complete conditional mmap state, with unresolved zero obligations | None |
| 3 PRIVATE_STAGE_NO_ZERO | Complete conditional munmap/mprotect state; no new-page zero is needed | None |

Protocol errors include shape -EINVAL, stale snapshot -EAGAIN, and internal/header/recompute mismatch -EIO. The exact original request-provider u64 result is forwarded. PMM/map/shadow u32 results are zero-extended into full words; owner/stage results retain all64 bits.

The current context and envelope stay unchanged on every ordinary return. Private bytes may change before a later refusal: the inner plan, full copies, count records, failed step after-image, accepted-prefix records, staged book, ownership diagnostics, or shadow output. The module preserves those actual effects and does not call them rollback.

A previous READY may survive a shape refusal because no bytes are touched. A validator preflight refusal also preserves the bundle. In either case the new nonzero return cannot reauthorize that old record.

## Full independent validation

The validator takes two contiguous512-KiB halves. It treats the first as read-only and uses the second as separate mutable recomputation space.

Its early checks perform no writes:

1. Exact public lengths.
2. Outer magic/version/outcome, zero-scope fields, extent, reserved word, and bounded record counters.
3. Byte-for-byte equality of the entire128-byte envelope and entire122880-byte current snapshots.

The header check is deliberately not advertised as complete validation. The next step calls the same complete preparer into the second half, invoking all actual original ordinary providers again in eventual qualification. It then compares **every one of the524288 bytes**. The comparison includes all headers, inner original plan, full snapshots, full private context, both count records, all64 step rows, every complete metadata image and obligation, unused records, and padding.

A late recomputation refusal propagates its actual result and retains its private effects. A final mismatch returns EIO and may leave a complete READY second half. Neither condition changes the first half, and neither grants permission to use that recomputed record as a live transaction.

## Exact source reuse

The ABI lists complete original and derived hashes for twelve helpers:

- Six byte/view primitives from the fixed request caller.
- Original `ac_pmm_exact`.
- Original `ac_transition_exact`.
- Original `ac_protect_preserved`.
- Original `ac_live_stage`.
- Original `ac_shadow`.
- Original pool-pair `dp_transition`.

Each full function is reconstructed by the listed whole-identifier replacements, and the inverse restores every original byte after the documented trimEnd extraction. No control-flow block is deleted.

For shadow, the two original equal-signature external calls become calls to a private `vt_shadow_call` wrapper. That one wrapper invokes the entire unchanged original shadow export. This retains both original branch bodies while making the new caller's external-site inventory explicit. The full native graph must still account for the wrapper's frame.

There are 61 component-authored functions and 12 complete inherited functions. The authoring-time text inventory found 73 total functions, 229 blocks, 314 calls, 7 external call sites, and 82 view-loan values with one syntactic end each. All 73 functions are reachable from the two exports without a recursive edge. These text/type/edge/effect checks are not a substitute for the real compiler's borrow checking, native gate, or stack proof.

## Physical zero and publication remain separate

The existing privileged zero terminal is preserved as a future dependency, not imported by this ordinary module. Its actual implementation checks IF, CPU mode, real root extents/disjointness, original request fields, metadata and allocation transition, and a real CR3/identity-map path before issuing physical zero stores.

Its legacy transport bounds are exactly12587008..67108864. New domain bounds must not be substituted for those constants, and the old global transport check must not be described as task-domain provenance. The logical obligation row deliberately uses a distinct layout.

To preserve the original physical allocation/zero order, a future qualified coordinator must hold the real selected task/domain transaction, reproduce each PMM step on separate private metadata, compare the complete recorded result, invoke the actual zero on the exact before/after roots, and stop at the first nonzero result before performing the next allocation or zero. Only after every required zero may it reproduce and compare the remainder, recheck freshness, perform a separately qualified physical publish, and commit logical state.

That coordinator, hardware-root binding, import/profile composition, task serialization, real zero result custody, publication, and commit do not exist in this source checkpoint. No ordinary scalar or byte record can replace them. The precomputed proposal also does not prove that an original zero would not have failed before a later ordinary precomputation refusal.

## Space, stack, and next qualification

The 524288-byte proposal and1048576-byte validation bundle need actual storage reservations. Their numeric interface extents do not prove fit in the existing resident window. Any future physical placement must exclude other contexts, tables, status aliases, copy windows, all four stacks, and the complete native image. Domain records do not authorize a second bootstrap grant or concurrent ownership of the same physical pages.

All15 complete exports require fresh static analysis in the final eight-object graph under the unchanged policy:

```text
required_stack_bytes = 3 * (complete_native_bound + 8) + 4096
required_stack_bytes <= 65536
```

No old standalone margin is inherited as proof for the new caller. No provider is dropped, no capacity enlarged, and no reserve reduced. The next compile-only builder must preserve fresh whole original references, the unchanged cap24 gate, complete text/metadata bindings, all-source/output reread, and every failure artifact. It must not load or call the new subject library.

A later independent ordinary campaign may exercise this code only with full legal allocations and normal returns, compare every input/output/guard byte, replay complete call records, and distinguish actual original provider entries from controlled fixtures. Real zero, default mmap/munmap/mprotect, physical publication, live commit, and guest behavior remain unqualified until their separate integration and evidence exist.
