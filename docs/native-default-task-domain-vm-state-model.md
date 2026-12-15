# Independent ordinary domain VM-state model and cases

## Current provenance-only synchronization

The current production snapshot is `efcb491b49ed7f0d951a193c16d989cfd9253797`. This revision updates source identities only. Every semantic function and class in the six state/request/transition model files is byte-identical to the reviewed predecessor. State and request cases remain entirely unchanged; the transition case source changes only its oracle-hash assignment and top-level HIA-source assertion.

| Current input | Bytes | SHA256 |
|---|---:|---|
| state HIA | 49989 | `087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e` |
| state ABI | 77854 | `ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214` |
| state oracle | 10722 | `2761c513443bcfeaa752da97187d6e3138bae570e3302314750b3fe8883f9d14` |
| state cases | 38877 | `af7b3234e294a931789ab496224f2ab04821961bb68ce87f4c62d099199bca7a` |

This source synchronization performed no Python/AST/model/compiler/native/guest execution and grants no new qualification. Original model and native evidence keeps its exact old source identity. In particular, the parent-provided transition MODEL_ONLY_PASS at `9fc2ff44` remains evidence for `bc618a94e5ef98d178ba30a1626170222ae20324` and production `f37cafd2a0efbf45219bdc00e879b46dbe684adc`; it is not transferred to this snapshot. Any later result must identify its actual current inputs independently.

## Retained original authorship and evidence description

The remainder below is retained verbatim as the original authored description, including its then-current source pins, provenance and execution status. The current source-binding table above supersedes those historical identity labels; all ordinary-byte semantics, designed cases, scope exclusions and original evidence remain intact.

Status: **SOURCE IDENTITY UPDATE; revised package not executed by this checkpoint**. The oracle's two VM source/ABI constants now bind the shape-helper revision; its complete prediction logic and the complete case source are unchanged. The prior eight-source package has separate disk-adapted MODEL_ONLY_PASS evidence, described below. That prior result does not relabel this revised package as executed and does not qualify any native VM-state behavior.

This package predicts the complete final bytes of the three ordinary VM-state entries. It never reads or interprets HIA source, imports a build helper or runner, loads a native object, calls a syscall, touches physical memory, installs a table, creates a guest, or authorizes a commit.

## Source identities and independent construction

The current contract is bound to these complete files at `e280ae7dab9622e9857399418f2ff1354ee19d5d`. The only HIA behavior-neutral extraction moves the original eleven shape instructions into a private helper that returns before the original paging chain; all post-shape init blocks and the other 31 complete bodies remain identical to the predecessor:

| Source | Bytes | SHA256 |
|---|---:|---|
| src/default_task_domain_vm_state.hepta | 49800 | `13b1d5eb9032bfa6da5333da353cb043e0e17d66fd6d3e4ac8783401576e031e` |
| compatibility/default-task-domain-vm-state-abi.json | 48638 | `dc7a97ef1b3fc5d6b2e603a129d9cea00f1bc83cb8f1e67326ae5aaf00febf7b` |
| docs/native-default-task-domain-vm-state.md | 21119 | `374513e0ce79abaa57ae9b45c634696aa22c14a17ca732a2edf526d02cb63b10` |

The oracle constructs the 32-word configuration header from semantic fields and interval arithmetic. It checks the 16-word logical state through generation, count, parity and history equations. The logical-table comparison derives the expected frame and fixed flags from all 64 owner slots and checks all 512 table words. These algorithms do not execute the HIA control-flow graph or reuse a generated native result as an expectation.

The original independent paging and owner models represent the unchanged imported checks. The case helpers may use the existing paging, owner and paired-pool fixture models to construct complete records. Their setup calls are Python model work and are not native caller or provider entries.

The updated oracle source is 10722 bytes, SHA256 `194884de766bcd93fbe80bae60c6eb8a4315b9a5a6a6b5ab4e6d2de0924797f3`. Reversing exactly its `SOURCE_SHA256` and `ABI_SHA256` replacements reconstructs all 10722 original bytes, SHA256 `80bc1c1cd05b14a7fffc3ef414bc33e2e6f6cfb558940f7543d343cf1723349b`, from `ade4f29aa7dea1304995c6ae269d14cc4bfbdce7`. The complete case source remains 38877 bytes, SHA256 `af7b3234e294a931789ab496224f2ab04821961bb68ce87f4c62d099199bca7a`; no case, prediction function, fixture dependency or expected count is changed.

The original eight model sources retain two failed audit attempts with exit137. A third pure-Python audit used explicitly reported runtime-only disk storage for the original Suite rows and retained roots, preserved the original constructor/add/campaign functions, and reached MODEL_ONLY_PASS for 4461 rows, 2636 reuses and 6555 distinct allocations. Its identity remains the original oracle and the six unchanged prior models plus the unchanged cases. That evidence is not an unadapted in-memory campaign result, a run of this two-pin revision, a native call count or a stack qualification.

The original HIA source also retains its separate native stack FAIL: init C=20488 yielded `3 * (8 + 20488) + 4096 = 65584`, above the fixed 65536-byte allocation. The shape-helper source revision subsequently passed complete native static qualification in GitHub run 49471996844: init C=20328 and the same formula requires 65104 bytes; all eight complete exports pass the fixed stack bound. That compile-only result made zero VM subject entries and is not a run of this Python model package. The strict source/model equality checks remain mandatory; they are satisfied by this explicit identity patch without altering the model algorithms. Future same-HEAD preparation and actual complete-root native comparison must obtain their own results.

## Public model interface

| Entry key | Ordered complete roots | Writes |
|---|---|---|
| init | config64, paging24704, context122880 | Success may write context0..383 and12288..16927 |
| check | config64, context122880 | None |
| stage_check | config64, context122880 | None |

`SIZES` preserves that insertion order. `predict(entry, bodies, lengths=None)` returns a full-u64 result, every complete allocated root including its tail, and JSON-native model information. Unknown entry names and undersized backing allocations are model misuse errors. A mismatched declared shape with sufficient real backing returns EINVAL with unchanged roots.

The fixed effect fields are `vm_initialized`, `vm_check_passed` and `vm_stage_check_passed`. All are booleans. Additional fields distinguish current admission and candidate consistency. `stage_commit_authorized`, `observed_import_calls`, actual activation and intermediate publication observation remain false.

`model_import_path` describes only direct source-level imports. Init records the original paging checker; its indirect owner path is separately marked as model data. Current admission records one owner checker. Stage can record a second owner checker after successful current admission and the generation-exhaustion test. These are model paths, never instrumented native-call counts.

A future host runner can use the existing row protocol: `name`, `entry`, `category`, `before`, `lengths`, `root_ids` and `reused`. `campaign(seed)` returns rows and a design dictionary with `planned_distinct_allocations` and the explicit source-only scope.

## Initialization and exact preserved bytes

Init first predicts the original complete paging check over config64, context0..65599 and the whole 24704-byte image. It forwards a nonzero result unchanged, including the initial-only scope refusal. Only after that check succeeds does it require both context0..4095 and context8736..40959 to be zero.

Its final-byte prediction copies the entire 4640-byte current owner into the candidate owner and publishes the full 256-byte header and 128-byte state. Every remaining context byte and both readonly roots are preserved. The model describes the final result; it does not pretend to observe the intermediate source write order or an atomic publication.

All sixteen fixture families retain the complete VFS and extended tail. The original domain roles remain code, stack and four data frames. The initial candidate has generation 1 copied from the current owner. A stage check therefore rejects that copy until a distinct next-generation candidate exists.

The retained initial histories call init, current check, rejected initial stage, repeated init and current check again. They carry the same logical roots and complete prior model bytes across the changing two-root and three-root signatures. The later native runner must retain actual allocations and observed bytes at those same transitions; it must not reset them from this model.

## Current state and operation history

Current admission preserves this refusal order: exact shapes; numeric config geometry; complete original owner check; slot and complete header equality; state invariant; selected logical table.

The state requires a nonzero full-u64 generation matching the current owner book, commit count equal to generation minus one, selected bank equal to its parity, domain used size and arena count, exact nonzero book-slot count, exact remaining free count, and three zero reserved words.

Generation 1 additionally requires an empty anonymous book and zero last result, kind, first and length. Later history admits only mmap (9), mprotect (10) and munmap (11). The interval must be nonempty and fit within 64 slots. Mmap's recorded result is the anonymous base plus the first index times 4096; munmap's is zero; mprotect's is zero or the full-u64 ENOMEM representation.

These are consistency constraints over supplied records. A passing synthetic mmap or mprotect history does not establish that such a syscall occurred or that the listed transition is the result of a requested operation. The cases retain that distinction, including ENOMEM histories and states whose independent current ownership is not derivable from a particular supplied request.

Full-u64 generations include both sides of the 32-bit boundary, the high bit and UINT64_MAX. A current state at UINT64_MAX may pass a readonly current check. A stage check of that admitted current state returns EOVERFLOW before examining the candidate.

## Logical tables as inactive data

For an owned slot, the comparison fixes the frame, NX and user bits while permitting only P, W, A and D differences. It separately rejects W without P. The three admitted P/W states and all four A/D combinations are exercised at positions 0, 31 and 63 for both domains and both selected banks.

An unowned entry is exactly zero. Entries 64 through 511 are also exactly zero. Both current-bank choices and both opposite-bank choices receive an individual data case for every one of their 512 words. Domain slot alternates by word index. A changed address bit makes each of these word cases unambiguously inconsistent.

These are ordinary byte arrays. A PROT_NONE encoding is never installed or dereferenced, and no protected-memory access is attempted. Invalid flags or frames are inert record values, not modified machine code or a fault probe.

Current checking deliberately leaves the opposite bank and candidate owner outside its admission. Separate cases alter those complete unused records while preserving a valid current state. A current-check success therefore carries no candidate qualification.

## Candidate consistency boundary

Stage first completes current admission, then checks generation headroom, the complete candidate owner, exact next generation, and the whole opposite logical bank. It changes no root and writes no READY value.

The retained stage cases use legitimate but independently supplied candidate ownership sets, including counts different from the current set. They perform stage, current check and repeated stage on the same records. The current generation and all bytes remain unchanged, and `stage_commit_authorized` remains false.

The cases do not infer a requested allocation, release, protection delta, physical zero completion, privileged publication, task freshness or commit right from this consistency result. Current and candidate describe alternatives for one domain; they are never two independent allocation grants.

## Exact authored inventory

The design is **4461 modeled entries = 269 init + 2403 check + 1789 stage_check**. It contains 9191 root arguments, 2636 retained-root uses and 6555 distinct logical allocations across 25 categories. These are static design counts until this new campaign is actually evaluated and, separately, a native runner completes its own journals.

| Category | Init | Check | Stage | Root reuses |
|---|---:|---:|---:|---:|
| retained-initial-lifecycle | 32 | 32 | 16 | 144 |
| complete-zero-target-exclusion | 64 | 0 | 0 | 0 |
| original-initial-paging-refusals | 32 | 0 | 0 | 0 |
| full-u64-config-admission | 72 | 72 | 72 | 0 |
| complete-resource-extents-and-overlaps | 20 | 20 | 20 | 0 |
| valid-config-snapshot-freshness | 10 | 10 | 10 | 0 |
| all32-header-words | 0 | 192 | 192 | 0 |
| all16-state-words | 0 | 96 | 96 | 0 |
| retained-full-u64-generation-count-bank | 0 | 132 | 0 | 132 |
| valid-operation-history-data | 0 | 256 | 0 | 0 |
| invalid-operation-history-data | 0 | 56 | 56 | 0 |
| all-owned-pte-permission-encodings | 0 | 144 | 0 | 0 |
| forbidden-owned-pte-fields | 0 | 156 | 0 | 0 |
| every-selected-table-word | 0 | 1024 | 0 | 1020 |
| every-candidate-table-word | 0 | 0 | 1024 | 1020 |
| retained-stage-is-not-commit | 0 | 48 | 96 | 192 |
| candidate-next-generation | 0 | 0 | 24 | 0 |
| exhaustion-before-candidate | 0 | 0 | 8 | 0 |
| original-candidate-owner-refusals | 0 | 0 | 56 | 0 |
| ignored-scratch-and-vfs-preservation | 0 | 48 | 48 | 0 |
| current-check-does-not-admit-candidate | 0 | 24 | 0 | 0 |
| opaque-domain-provenance-scope | 12 | 12 | 12 | 0 |
| first-refusal-precedence | 8 | 4 | 14 | 0 |
| fully-allocated-shape | 19 | 13 | 13 | 0 |
| seeded-readonly-stage-histories | 0 | 64 | 32 | 128 |
| **Total** | **269** | **2403** | **1789** | **2636** |

The table follows the explicit loops and constants in the case source. Case names are unique. Every row retains the complete root bytes and declared lengths; exact entry/category/reuse/allocation totals are asserted when the campaign is later invoked. All literal result and refusal-stage expectations are also checked by that future Python invocation.

The selected- and candidate-table inventories account for 2040 root reuses: each of the two current-bank choices reuses one immutable config allocation for each domain while each changed table lives in its own complete context. Retained initial histories add 144, generation repetitions 132, retained stage sequences 192 and seeded readonly histories 128.

The 45 malformed-shape rows are fully backed: 19 init rows and 13 for each readonly entry. Each root is allocated conceptually to at least the larger of nominal and declared length, with an additional owned tail. There are no inaccessible pointers or impossible enormous backing allocations. Full-u64 boundary coverage applies to record fields, not fabricated host memory sizes.

## Whole-root scope and opaque provenance

Every success and refusal has a complete before/after prediction. Init preserves all bytes outside its two publication ranges; readonly calls and every refusal preserve all bytes. All owned tails are retained.

The scope cases also demonstrate that some original domain request provenance and unused context bytes are opaque to these predicates. Structural admission does not authenticate boot firmware or reproduce the original allocator's first-fit provenance. The complete domain/owner/paging composition remains subject to the external immutable-boot and once-only bootstrap authority.

Physical addresses remain numeric fields throughout fixture construction and prediction. There is no conversion to a host pointer, real frame reservation, CR3 or TLB operation, usercopy, syscall execution, task selection or concurrent publication.

## Complete source closure and qualification requirements

A runner must retain the new oracle and cases together with all six prior model files:

| Dependency | SHA256 |
|---|---|
| tests/default_task_domain_paging_oracle.py | `26ca34225d4df3e6fdac36661fdbfbf8a25aeeff6def4149fd609a353cb85b9e` |
| tests/default_task_domain_paging_cases.py | `507bc0f16ff8d2aa9f4c357bbfc62a1fa2787709128d3f93d3ddbf36e34e25b4` |
| tests/default_task_domain_owner_oracle.py | `6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3` |
| tests/default_task_domain_owner_cases.py | `61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1` |
| tests/default_task_pool_pair_oracle.py | `0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4` |
| tests/default_task_pool_pair_cases.py | `e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85` |

The new model document is part of the host source closure. A future native qualification must independently reproduce the unchanged whole objects, actual compiler identities and source inputs, original capacity 24 gate, all eight export text bindings and full transitive stack bounds. It must invoke the three true exports on legitimate owned buffers, save complete guards/returns before assertions, retain actual allocation histories and replay all original journals.

No number in this source-only inventory substitutes for those native observations. No new native, privileged, physical or guest entry was executed during authoring. Full runtime and Linux acceptance remain **HOLD**.
