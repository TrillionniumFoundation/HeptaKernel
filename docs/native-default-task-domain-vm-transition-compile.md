# Strict domain VM transition compilation

This candidate builds and inspects the complete ordinary VM transition graph. It preserves the existing request, state, paging, owner, anonymous-map, PMM-pages and anonymous-shadow providers as whole objects. It adds two transition exports, admits eight objects through the original capacity-24 native gate, binds their entire linked text and metadata, and analyzes all fifteen complete export paths.

This equivalent source-restructuring candidate is authored and unexecuted. Its creation runs no compiler, gate, subject entry, provider entry or guest. Root has measured the predecessor transition graph and it failed the unchanged stack policy, as recorded below. A successful future job for the revised exact inputs must report **COMPILED**. Ordinary behavior, physical allocation, page clearing, live mapping publication, task activation and default mmap/munmap/mprotect remain separate, unqualified work.

The original request dependency has since produced a real fixed-stack failure in run 49479035237/job 152317679676, as reported by root: prepare C=21,192 requires 67,696 bytes, and validate C=22,120 requires 70,480 bytes. The first reduction at 9ec4739d72aa1a2f7bf71f12f9d19fbb11808990 passed prepare at C=20,008 but failed validate at C=20,504 / required 65,632. Root then completed the full local static build of bed2: all 11 request-graph exports passed, prepare C=20,008 / required 64,144, validate C=20,024 / required 64,192, and maximum state init C=20,328 / required 65,104. All four original provider hashes remained unchanged. That separate build had zero subject/guest entries and zero new producer bootstraps. These request-reference measurements do not qualify a transition caller. That historical revision pinned the request source at bed2a3866fc2cdb3492c8a151a2f79ae2524f94a. The preserved a74 dependency-only predecessor pins the explicit ff00 request and 63bff state packages described below; both complete references must be freshly reproduced before the final graph can obtain COMPILED. No capacity change or provider removal is allowed. The subsequent complete fe3f transition build failed: root reported prepare C=23,704 / required 75,232 and validate C=24,632 / required 78,016; all thirteen retained exports passed. All eight objects and fifteen complete exports had been analyzed. Those measurements remain attributed to the original f37 source and fe3f build. The intermediate 416cb record remains unqualified. Root subsequently measured the c14e/e9d159 source with current dependency packages in the efcb build: prepare C=22,136 / required70,528 and validate C=22,168 / required70,624 both failed, with the other thirteen exports passing. Root subsequently completed the third full transition static build of that R2 source: all 44 object compiles, eight original gates and fifteen export analyses completed; the thirteen retained exports passed. Prepare C=20,952 / required 66,976 and validate C=20,984 / required 67,072 both failed the unchanged policy. Those measurements remain attributed to the original 79,802-byte R2 source, not the new R3 candidate.

The historical R2 HIA is saved at 047bd18cbb83b63b5d2c706a46269abbc2dfca14, SHA256 0b66028cf34a63424274d0ac76aa1037d9e9e4baedd7f5a555cb9616fb132a64. It retains 62 complete c14e predecessor bodies and all twelve exact derived helpers, changes four bodies and adds five private helpers. Before-count and PMM operation now return between top-level phases. Each PMM step moves its 966-byte pre-call fragment and 1,664-byte post-call fragment verbatim into separate helpers, retaining all metadata snapshots, request/reply checks, full-width errors and private late-failure effects. The unchanged original PMM call runs between those helpers. The complete original request borrow/call/end remains directly in each public entry. This is an equivalent sequencing candidate, not a measured stack result.

## Current map-path candidate

The current HIA is 80,167 bytes, SHA256 05cbba4ca28d14fcbe21789a268e05286e8d59b02aeaa2a09def256fca6ecaae, saved at source checkpoint 5ffb949cb41a4b6f8d3e46ebb758dc4de36554bf. It keeps seventy complete R2 bodies unchanged, changes only vt_map and adds vt_map_prepare and vt_map_finish. Both public entries, all twelve exact derived helpers, seven static import sites, all original providers and all phase/refusal guards remain unchanged.

The exact 862-byte pre-call fragment prepares the same request and clears the whole reply; it returns before the unchanged 189-byte context borrow/map-wrapper call/loan-end runs. The exact 1,254-byte suffix moves after the call, with only its v23 identifier renamed to the actual u32 status parameter. That suffix still records the zero-extended return, checks the full reply and preserves the original 0/-EIO behavior. Byte counts in this proof exclude the final function newline. All seventy unchanged bodies and all three fragments are hashed separately.

The strict builder first reverses the map split to reconstruct the complete old 79,802-byte R2 source and separately checks forward reconstruction of all candidate bytes. It then invokes the preserved PMM-path reconstruction with that old source and its saved 71-function inventory. That second proof reconstructs the 77,776-byte c14e source for the historical returned-phase and dependency contracts. Current and historical inventories are never substituted for each other.

Only source_binding, the new map reconstruction helper and the historical PMM helper's explicit old-source identity change in the builder. All twenty-seven other original builder functions remain byte-identical, including compilation, original gate use, whole text/metadata custody, all fifteen stack analyses, aggregation and failure artifacts. The build still performs 44 object compiles and eight original gate calls. The workflow preserves every original producer, command, branch guard, fixed policy and artifact step.

This candidate remains uncompiled. No new native hash, C bound, resident fit or behavior result is asserted. All eight behavior pins remain PENDING. Actual complete analysis must determine the new longest path before COMPILED can be accepted.

## Files and invocation

The three new files are:

- tests/default_task_domain_vm_transition_build_support.py
- .github/workflows/native-default-task-domain-vm-transition-compile.yml
- docs/native-default-task-domain-vm-transition-compile.md

The revised subject is src/default_task_domain_vm_transition.hepta, with compatibility/default-task-domain-vm-transition-abi.json and docs/native-default-task-domain-vm-transition.md.

The API is:

~~~python
build(output, *,
      core_compiler,
      disjoint_compiler_dir,
      views_compiler_dir)
verify(result)
compile_source(output, compiler, source, *,
               name="default-task-domain-vm-transition")
~~~

The complete build command is:

~~~sh
python3 -I -S -B tests/default_task_domain_vm_transition_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --views-compiler-dir build/link-views-compiler \
  --output build/default-task-domain-vm-transition-native
~~~

The mutually exclusive reread command is:

~~~sh
python3 -I -S -B tests/default_task_domain_vm_transition_build_support.py \
  --verify-report build/default-task-domain-vm-transition-native/report.json
~~~

Rereading rechecks complete source, tool, compiler, gate, snapshot, object, linked-file and output identities and recomputes the static export bounds. It neither recompiles nor loads or calls a subject library. Static analysis invokes the original disassembler as a file-processing tool.

Output directories must be fresh. The full reference builders run in independent child directories. No report paths or compiler identities are rewritten to reuse an old subject result.

## Narrow trigger and unchanged producers

Push execution requires codex/hia-task-domain-vm-transition-compile-*. Manual workflow_dispatch execution is also constrained by the job's identical branch-prefix guard. There is no main or pull-request trigger. A source-only branch does not authorize this job.

Push path filters include this workflow and src/**, compatibility/**, tools/**, tests/** and docs/**. A validation-only evidence change cannot trigger it. This file does not modify other workflows or claim that their branch filters were audited by this candidate.

The original timeout stays 45 minutes, cancel-in-progress is false and permission is contents:read. Upstream checkouts remain under existing ignored .toolchain paths. No source-cleanliness exception or broad ignore is added.

| Producer | Fixed source or predecessor | Output |
|---|---|---|
| Core | Hepta f33d8da316de8fdf27b504371f1a5310997ff548 | build/core-compiler |
| Kernel | Hepta 565ee9bb13c06e6aaf748611747617379b76c4c2 | build/kernel-compiler |
| Link views | Original Core source and Kernel producer | build/link-views-compiler |
| Link subviews | Original Core source and Kernel producer | build/link-subviews-compiler |
| Disjoint | Original Core source and Kernel producer | build/link-disjoint-compiler |

The complete producer command block remains 907 bytes, SHA256 5155898c98e73a2dc16c8d5d18259e8ce1c82d148dfe990f8337be7d73a5833f. The producer-qualification block remains 3,428 bytes, SHA256 b28d07c16bb94d55435b154a1207466cdccc51a70e55fa39a6f796681ee67e6a. Both are byte-identical to the request compile workflow at 5935919b7f9a2695d0f61bf9ef6fcfaecfbe9684.

Core B1/B2/B3 and both empty-PATH standalone rebuilds, Kernel's original validator, and all four native images of each views/subviews/disjoint successor retain their existing checks and released locks. No proposed lock, enlarged capacity or weaker qualification mode is introduced.

## Construction and exact counts

The builder first calls the complete request builder from ff00c42ada2562968566d5d9471f7334d44a0d3b. Its 69,817-byte source is fixed to SHA256 c0777908744688406260ea56cfebc6f008748792454f73516143e124effdd541. It selects the state source/ABI at 0f8b through the complete state builder package 63bff1f081bc382377c802db3092269a0fcb4220, whose 56,043-byte builder has SHA256 49c246689599c7ca2521ca03c1ad341934596e3fa1cc38f55da9cd4897445913. The full owner, paging, state and map references and the five-object request graph are recreated.

The retained historical bed2 request source had 31 complete functions: 24 original bodies are unchanged, three caller bodies change, four private helpers are added and one private recompute wrapper is folded into its sole caller. Its own strict binding verifies those identities, four exact extracted instruction segments and a real current-admit call on both public paths. The transition source-binding and final receipt retain this historical reduction record without treating its source assertions as measured stack results. The original 24-compile/5-gate request pipeline and all of its eleven export checks remain intact.

The current request has 30 complete functions, with 28 unchanged complete functions and two public entries changed only by exact inlining of the original config-view/state-check/end sequence; its former private wrapper is removed. The request binding reconstructs the complete historical 31-function source, invokes the entire prior reduction verifier, and verifies the two current call sites. Current state has 34 functions, including all fourteen unchanged inherited helpers and all fourteen unchanged local init functions. Its complete reconstruction proof records 28 preserved, 3 changed, 2 removed and 3 added functions, plus all nine moved fragments. These fields are independently carried into the transition receipt.

This builder next independently compiles and admits the whole PMM-pages object and the whole anonymous-shadow object. Finally it compiles all eight final objects twice. The seven retained final objects must equal the fresh references byte-for-byte at the explicitly declared current sources. This is not a claim that the newly recompiled request/state objects equal their historical f37, bed2 or e280 objects. The final receipt states that distinction and preserves old evidence attribution.

| Admitted graph, in order | Fresh objects | Object compiles | ABI records | Relocations | Original gate calls |
|---|---:|---:|---:|---:|---:|
| Request reference: owner | 1 | 2 | 3 | 0 | 1 |
| Request reference: paging + owner | 2 | 4 | 6 | 1 | 1 |
| Request reference: state + paging + owner | 3 | 6 | 11 | 4 | 1 |
| Request reference: whole map | 1 | 2 | 1 | 0 | 1 |
| Request reference: complete request graph | 5 | 10 | 16 | 7 | 1 |
| Independent whole PMM pages | 1 | 2 | 1 | 0 | 1 |
| Independent whole shadow | 1 | 2 | 1 | 0 | 1 |
| Final complete transition graph | 8 | 16 | 26 | 14 | 1 |
| Total | 22 | 44 | — | — | 8 |

The inherited request reference contributes 24 object compilations and 5 gates. Independent provider references contribute 4 compilations and 2 gates. The final graph contributes 16 compilations and 1 gate. Reference and final compilations therefore sum to 28 + 16 = 44.

These are subject-object compilation counts, excluding the five producer bootstraps and the gate's own compilation and qualification. They are not the entire job's compiler invocation count. Original gate execution is separate from subject execution. All forty-four subject-object compilations use the existing empty-PATH double-compile helper; both complete stdout objects must equal the saved object and both stderr files must be empty.

The count_inventory report follows explicit reference reports and enumerates 22 distinct object paths and 44 distinct generation stdout/stderr pairs. It rereads every source/object pair and records eight separate gate inputs and outputs. It derives 44/8 from the graph sequence 1,2,3,1,5,1,1,8 and these actual files, rather than trusting only declared totals. Repeated static verification is not counted as subject execution.

## Final graph and all exports

The final link order is explicit; the report's caller role names the transition object.

| Role | ABI records | Relocations | Exports | Metadata bytes |
|---|---:|---:|---:|---:|
| caller: transition | 8 | 7 | 2 | 2,592 |
| request | 4 | 3 | 2 | 1,312 |
| state | 5 | 3 | 3 | 1,632 |
| paging | 3 | 1 | 2 | 992 |
| owner | 3 | 0 | 3 | 992 |
| map | 1 | 0 | 1 | 352 |
| pages | 1 | 0 | 1 | 352 |
| shadow | 1 | 0 | 1 | 352 |
| Total | 26 | 14 | 15 | 8,576 |

Each object uses ordinary contract 1. The original gate's object capacity is 24 and ABI-record capacity is 1,024. The contract does not invent a limit of twenty-four ABI records.

These exact required counts bind the synchronized requestff00/state63bff dependencies. The transition caller has seven actual source import sites, including one request site in each public entry. The request caller now has three real sites, including its two original current-admission calls inlined at their public call positions. The complete graph therefore requires fourteen relocations. All records, complete exports and metadata extents remain unchanged; actual relocation validation and whole native graph analysis remain mandatory before COMPILED.

All fifteen exports are retained and analyzed:

- native_default_task_domain_vm_transition_prepare
- native_default_task_domain_vm_transition_validate
- native_default_task_domain_vm_request_prepare
- native_default_task_domain_vm_request_validate
- native_default_task_domain_vm_state_init
- native_default_task_domain_vm_state_check
- native_default_task_domain_vm_state_stage_check
- native_default_task_domain_paging_init
- native_default_task_domain_paging_check
- native_default_task_domain_owner_init
- native_default_task_domain_owner_check
- native_default_task_pair_owner_check
- native_disk_init_anon_map
- native_disk_init_pmm_pages
- native_disk_init_anon_shadow

Two exports are new; thirteen original exports remain. The inherited request validator and state initializer remain even when the transition caller does not invoke them. No provider function or export is sliced away to lower an unfavorable bound.

## Whole-source and adaptation binding

The transition source is 80,167 bytes, SHA256 05cbba4ca28d14fcbe21789a268e05286e8d59b02aeaa2a09def256fca6ecaae. Its current ABI is 137,123 bytes, SHA256 a86ae3ae9f9f628ea314f0f8b4864897426a686ecac4c7f0c4fa6f6450a4f9fd. The builder verifies both complete files, twelve provider-file identities and three derivation source-file identities by size, SHA256 and Git blob identity. All twelve current dependency-package files remain exactly those of a74: source, ABI, source document, strict builder, compile workflow and compile document for each of request and state. Current request source/ABI hashes remain 26fd1b1e19864d0262eddaaea506e634882ee8edc1236e4f98af7952f97cb3d9 / d985e3e309de22f02c6702199296deaac8ecad8278be5523bfd59a3b1795431a; current state source/ABI hashes remain 087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e / ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214.

All twelve complete derived functions are reconstructed from fixed source bodies using exact whole-identifier mappings and replacement counts. Inversion recovers every original function byte. Sixty-one non-derived bodies plus the twelve derived bodies cover exactly 73 unique source definitions. The current map-path binding verifies seventy complete unchanged R2 bodies, one changed body, two additions, the exact three map fragments and full forward/inverse reconstruction. It supplies the complete reconstructed R2 source and its original inventory to the historical PMM-path binding. That preserved binding verifies 62 complete unchanged c14e bodies, four changed bodies, five additions, exact original pre/post-PMM fragments and both public phase lists. It reconstructs the prior c14e source before applying the old 66-function restructuring and dependency-source contracts; it does not compare a changed current body to its historical unchanged-body record. The old 47-body proof remains attributed to that predecessor. Literal bases0/524288, exact request intervals, all providers and the fixed stack policy remain bound. None of these text checks replace compilation or stack analysis.

This covers the original PMM reply checks, map-transition exactness checks, mprotect preservation, live/stage check, shadow preparation and full 4,096-byte metadata transition predicate. The private shadow-call adapter retains the whole original export; it does not provide a reduced shadow implementation. Function inheritance does not replace whole-object custody.

The PMM source remains src/pmm_multi_arena.hepta, 64,581 bytes, SHA256 d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c. The original disk_init_pmm_build_support.adapted_source('pages') supplies only the source transformation. Independently checking its output allows only the program header, export declaration and first public definition's name to change. Inversion recovers the complete original, and all fourteen functions remain. Adapted source size is 64,639 bytes, SHA256 92e3be9e0cb4244aef5840b6f66bb95f7f7da31bc2e422e1801103f9d342976c.

The full default shadow source remains 48,940 bytes, SHA256 ac27706cba785171bcec24c4f8a2face853f54e29e4c5e014b9bdee8e4f5d9ba. Its original anonymous-model binding verifies the full adaptation and existing fixed-window constants against the older source. The new builder never calls the old model component's build or host loader.

The pinned request builder recursively checks its full state/paging/owner chain and map adaptation. Reference object hashes come from fresh compiles; unobserved object hashes are not supplied as purported evidence.

## Original gate and file-only link

Every admitted graph uses the unchanged capacity-24 native gate. The original sealed-object helper applies all four Linux memfd seals, value 15. The gate bundle and linked input descriptors refer to those same immutable object bytes.

The entire 256-byte gate output is retained and reread. Its magic, graph counts, object order and zero tail are checked. The gate's original object, loaded gate text, released lock, compiler hash, complete input/output and workspace remain bound.

The original gate's fixed native loader and existing compiler qualification loaders are permitted. There is no whole-job “zero CDLL” claim. The restriction is on subject libraries: the final transition library and all subject references are never loaded through CDLL or exposed as host-callable exports. Subject executions remain zero.

After admission, ld -shared --no-undefined -Bsymbolic links the sealed objects. nm must find no undefined symbols. The verifier requires ELF64 ET_DYN/machine 62 and rejects dynamic relocations. It reconstructs each complete linked text using only declared R_X86_64_PLT32 relocations, exact target symbols, E8 call opcodes and -4 addends. All export addresses/sizes and nonoverlapping whole-text intervals are checked.

The no-import owner, map, pages and shadow texts must equal their raw originals exactly. The complete .hia.abi section must equal the eight original sections concatenated in explicit order, with PROGBITS type, flags 0, alignment 8, size 8,576 and no extra bytes. These are linked-file observations. No loaded-subject-text or runtime result is invented.

## Returned phases and private failure effects

Preparation checks shape before any mutable borrow. Validation checks shape and the entire original proposal header/freshness before clearing work. Their internal work bases are literal 0 and 524288, and are not public scalar inputs. A returned `vt_clear_at` call clears the complete selected 524288-byte work extent. Preparation then borrows [256,128128); validation borrows [524544,652416), the same [256,128128) interval relative to its second half. Each public entry calls the complete original request export directly and ends that exact loan before any context copy or subsequent phase.

The returned phase sequence is conversion prefix, map, owner reconciliation, after-count, shadow, state stage check, resource counts/finish fields, then observation/status/magic publication. Every nonzero status suppresses later provider work. A successful RETURN_ONLY outcome also suppresses map and later conversion phases. The original request failure skips context copy and observation entirely. A later refusal retains original private writes and still records observation/status, without publishing success magic. The full u64 request admission result is kept separately from the evolving phase result so these two failure cases cannot be confused.

The state stage call retains its exact two read-only sibling views, full-u64 diagnostic store and loan-ending order. Validation compares all 524288 bytes only after successful recomputation; no header-only shortcut is introduced. None of these logical phases performs physical page clearing, live publication, commit, task activation or syscall completion.

## Aggregate complete-export stack proof

The unchanged original decoder, Analyzer, alignment checks, call graph and policy compute each complete transitive export bound C. The Analyzer still receives capacity 65,536. Every accepted export must satisfy:

~~~text
complete standalone peak = C + 8
required stack bytes     = 3 * (C + 8) + 4096
required stack bytes    <= 65536
~~~

The 8 bytes account for the external call return slot. The multiplier and reserve are fixed. No original provider, call or unfavorable export is omitted; a caller-only bound is not substituted.

A fresh Analyzer is used for each export. Successful analysis records the complete bound, reachable-function count and critical chain after requiring a real return path and no handoff. An analysis exception is saved with available partial function addresses; a complete bound above policy is saved as a separate policy failure. Both failures allow the remaining declared exports to be attempted.

Only after all fifteen attempts does the final collector aggregate and reject these failures. A common decoder or input-identity failure still fails immediately and is not presented as fifteen completed analyses. Interruptions are not converted into successful proof.

Each attempt updates standalone-stack.json. The caller report copies that partial or complete JSON even when aggregate rejection raises. “All declared analyses attempted” and “all complete export graphs analyzed” are distinct fields. A PASS requires fifteen complete analyses, empty analysis_failures and policy_failures, and every row's status PASS. Verification recomputes the entire report.

The revised graph's worst export and numeric bounds remain future measurements. They are not copied from earlier state, request, PMM or shadow components, nor from the original failed transition graph. Independent reference graphs retain their own unchanged proofs. Pure source-slot calculations are labeled projections only. The lower-bound report at 304a719f3155aeee517989101ab56c79ba3e00ed establishes why retaining the original near-limit request bound under any additional ordinary caller cannot pass; it does not substitute for measuring the separately reduced request/state providers and this whole revised caller together.

This proof is standalone. Future image work must include actual outer call frames and the fixed boot 65,536, fault 16,384, syscall 262,144 and IRQ 262,144 banks, with the same multiplier and reserve. A previous state's remaining policy margin is not automatically available native frame space.

## Buffer and physical-operation boundaries

Preparation takes a 524,288-byte ordinary mutable proposal. Validation takes a 1,048,576-byte bundle and writes its second 524,288-byte half after preflight. Both also take a read-only 128-byte envelope and complete read-only 122,880-byte current context. These interface extents do not prove suitable disjoint resident memory exists.

The source retains the complete request plan, current snapshot, private context, two full PMM count records, up to sixty-four PMM step records, complete before/after metadata and unresolved per-page zero obligations. Validation recomputes through the whole graph and compares every proposal byte, including snapshots, unused rows and padding. A nonzero return cannot authorize an old or late READY work copy.

Those requirements are source-bound here, not behavior-tested. No subject preparation is called; PMM, map and shadow provider entries are zero. The compiler and static Analyzer processing a provider object do not count as executing that provider.

Even eventual ordinary proposal success keeps zero_completed, physical publication, live commit and actual syscall completion zero. The original ac_zero terminal is not in this ordinary graph. Computing later allocations and obligations does not implement the original physical allocate→zero→retain ordering. The original zero source remains a scope dependency and is never called.

Future integration must prove selected-task authority, actual domain/current roots, exclusive transaction ownership, physical clearing, first-refusal fail-stop behavior, page-table publication and commit. This candidate neither establishes resident fit nor changes old VM/usercopy guards to admit its buffers. Stage consistency is not commit authorization.

## Complete closure and failure artifacts

Before producers run, CI requires HEAD == GITHUB_SHA, an empty git status and no prohibited qualification environment overrides. It freezes source_binding, complete recursive source_paths, CI inputs, upstream source identities and tool binaries. That future CI step parses every Python input for syntax; this authoring checkpoint claims no such execution.

The builder snapshots every source file. Its closure includes the complete request chain, original PMM source-adapter dependencies, map/shadow adaptation chain, zero-source scope dependency, decoder, policy, gate and compiler validators. Python import dependencies are traversed statically. Verification requires the exact source-path set, rejecting missing or extra declared source rows.

On success, CI rereads all five producer reports, the final graph, all reference graphs, every tool and every output file. Each source/CI input's Git blob is compared to the actual HEAD tree. The ending worktree must remain clean and at GITHUB_SHA.

The final same-HEAD receipt for this synchronized-reference checkpoint requires 8 objects, 26 records, 14 relocations, 15 exports, 8,576 metadata bytes, 44 subject-object compiles, 8 original gates and all fifteen complete stack paths. It records the complete accounting inventory and reference identities. COMPILED does not become a behavior PASS or runtime qualification.

Failure retention includes original command stdout/stderr, existing compiler images and objects, full source snapshots, reference reports, gate bundles/workspaces, linker logs, complete or partial stack receipts and the caller's failure report. The always step inventories existing artifacts without inferring completed compile or subject counts from partial files. The always upload includes entire producer/component directories and source-state, commands, preflight, environment, CI and preservation outputs.

| Report | Schema | Successful status |
|---|---|---|
| Final native graph | heptakernel.default-task-domain-vm-transition-native.v1 | COMPILED |
| Provider reference | heptakernel.default-task-domain-vm-transition-provider-reference.v1 | COMPILED |
| Static link | heptakernel.default-task-domain-vm-transition-static-link.v1 | STATIC_LINKED |
| Export stack | heptakernel.default-task-domain-vm-transition-stack.v1 | PASS |
| Source preflight | heptakernel.default-task-domain-vm-transition-compile-preflight.v1 | PREPARED |
| Same-HEAD receipt | heptakernel.default-task-domain-vm-transition-compile-ci.v1 | COMPILED |
| Existing artifact inventory | heptakernel.default-task-domain-vm-transition-preserved-output.v1 | PRESERVED |

PRESERVED means existing files were inventoried. It does not override failure or supply a missing same-HEAD success receipt. Root controls publication and execution. This candidate changes no ref.

## Current map-path and historical PMM-path receipts

The builder exposes `transition_map_path_restructuring` for the current source: 70 preserved/1 changed/2 added functions, 73 total functions, all three exact fragments, the complete reconstructed R2 input and full forward reconstruction. `transition_pmm_path_restructuring` remains scoped to that complete reconstructed R2 source: 62 preserved/4 changed/5 added functions and 71 total functions. `transition_stack_restructuring` remains scoped to its older c14e input. The workflow requires equality between the map proof's predecessor identity and the PMM proof's current identity, while its actual SOURCE_SHA256 and ABI_SHA256 refer only to the R3 candidate. All seven original import sites, all fifteen export paths, and the twelve actual provider-package files remain required. No historical 66- or 71-function evidence qualifies the 73-function source.

The current source inventory is 73 functions, 229 blocks, 314 calls, seven import sites, 82 view loans, 1,334 expression definitions, 462 block parameters and 1,648 instructions. The unchanged 71-function predecessor inventory is stored separately and applied only after exact whole-source reconstruction. Exact lexical checking covers 603 integer and ten Boolean constants. These are authoring text counts, not compiler output. The workflow's eventual receipt checks current source and ABI hashes and the recomputed reconstruction fields before accepting COMPILED.

All original compile/gate paths and counts remain unchanged: 24 request-reference object compiles, two independent PMM-page compiles, two independent shadow compiles and sixteen final-object compiles, totaling44. Eight original gate admissions, eight final whole objects,26 records,14 actual expected relocations,15 complete exports and8576 metadata bytes remain mandatory. The source extraction helper adds no subject execution. The original all-export aggregation still records every path before rejecting a fixed-stack failure; partial outputs and complete raw failure logs remain artifacts. No object pin is supplied by this source-only candidate, and no successful predecessor reference substitutes for final-graph acceptance.
