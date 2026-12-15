# Independent normal model for initial domain paging

Status: **AUTHORED, NOT EXECUTED**. These files contain a Python byte model and a deterministic ordinary-buffer case design. Neither Python preparation nor the HIA subject has run for this checkpoint. The designed 4,724 entries are not execution evidence.

The unchanged subject source is a966205ba3851edc3ec65dcab94f0d9371334546. The model does not parse or interpret its HIA control flow. It independently builds a page-table hierarchy and compares complete byte arrays. Every physical-address field is an integer in a record. No such value is dereferenced, and no table image is activated.

## Exact subject and model interface

| Subject input | SHA-256 | Git blob |
| --- | --- | --- |
| src/default_task_domain_paging.hepta | 4b3ba831adf97762c888634013d50a544350a763bb68fa4d10bc27fdadb5018f | 0575901916937f1d00ed86f060ea5652095412a1 |
| compatibility/default-task-domain-paging-abi.json | 1da30dc4ff90908262368bed2d2eea9a380f253dcde62f0376c52474112c7854 | a9259a2e9dc7020c66acae3e3c9b7afe0255b3ba |

Both entries take 64-byte config, 65,600-byte context and 24,704-byte image as three views, fitting six ABI words. Init alone has a mutable image. Check is wholly read-only. The public exports are native_default_task_domain_paging_init and native_default_task_domain_paging_check.

The independent model exports MASK, SIZES, EXPORTS, canonical_image and predict. SIZES has the two keys init/check, each with (64,65600,24704). predict(entry,bodies,lengths=None) returns the exact full-u64 status, all complete allocated after-roots, and a JSON-native info dictionary. Allocation tails are included and preserved. Every declared length must fit a real ordinary allocation; model misuse raises a host exception rather than becoming a subject result.

The info keys model_import_path, modeled_owner_check_calls, paging_initialized and paging_check_passed distinguish model attribution from observation. Config and shape refusal have an empty path. Later cases name the single original owner-check import. Calling the independent Python owner model is not an independently counted native provider entry. The model reports observed_import_calls=false and actual_activation=false.

## Independent table construction

The oracle creates six separate 512-word arrays for PML4, PDPT, low PD, low PT, user PD and user PT. It establishes the four-level links by table address, fills the retained 512 supervisor huge-page identity leaves, and installs user/copy/loader/guard mappings by virtual-address indices. It then flattens the six arrays in their physical order. This avoids reproducing the HIA flat-index branch chain.

The entire 24,576-byte table body is defined, including every absent entry. The code frame is domain role0, stack is role1 and data frames are roles2..5. Loader aliases use code and four data roles, skipping stack. Copy and guard backing come from the config. The model retains the original supervisor higher alias and broad low identity map; this is not a hardened global W^X or isolation claim.

The following 17 entries replace the baseline:

| Independent mapping group | Entries |
| --- | ---: |
| User code, stack and four data leaves | 6 |
| Supervisor loader aliases for code and four data leaves | 5 |
| Two private copy leaves | 2 |
| Supervisor guard leaf | 1 |
| Low split-table, user directory and user table links | 3 |
| Total | 17 |

Flags are exact, including NX. No accessed/dirty bit is masked. The image is a canonical private preactivation record, not a live table validator.

The oracle appends the complete 128-byte receipt: magic, version, image size, domain slot, generation1, six frames, 17 patches, reserved zero, and all 64 original config bytes. Every successful init is compared against all 24,704 expected image bytes. A check first compares the complete receipt and then the complete table body. The native byte result alone cannot observe magic-last store order, atomic publication or synchronization.

## Admission, lifecycle and refusal boundary

The eight config words are checked as ordinary unsigned 64-bit integers. Resident start is exactly 0x100000; page-aligned resident end lies above it and no higher than 0x5df000. The four page-aligned resource extents are the complete 24,704-byte image, 8,192-byte private copy area, 4,096-byte guard backing and 122,880-byte complete context. Mathematical interval arithmetic checks every full extent, overflow and all six unordered resource pairs. The actual context view is only 65,600 bytes; excluding merely that prefix would be insufficient.

After config admission, the independent owner oracle validates the complete 16,384-byte domain and 4,640-byte owner slices. The HIA caller is expected to call the complete unchanged owner object once and forward its complete status. No instrumentation or replacement provider is introduced by this case design.

This version is initial-only. Slot must match; generation must be 1; all 64 anonymous slots must be zero; and the complete current 4,096 metadata bytes must equal the retained domain claimed metadata. A valid later owner, including generation UINT64_MAX or a valid nonempty anonymous set, returns -95. Generation zero is first refused by the owner checker with -22. A malformed bitmap is likewise first refused by the owner checker, usually with -5.

For an admitted exact owner with no anonymous entries, equality of current and claimed metadata follows from the earlier complete geometry/set checks. Ordinary dirty-metadata cases therefore test the actual owner-first refusal. They do not falsely claim to observe the later redundant metadata-equality guard independently.

Every init refusal preserves all roots. A successful init fills only an entirely zero image. A second init with that retained image returns -16. Repeated checks preserve config, context, image, allocation tails and guards. A failed check does not authorize an earlier receipt.

Full-u64 -22, -95, -16 and -5 are compared without truncation. The real unchanged owner currently supplies its documented -22/-5 refusal classes; arbitrary nonstandard 64-bit provider statuses are not claimed as exercised by this inventory.

## Fixture and source closure

Four Python dependencies are explicit:

| Dependency | SHA-256 | Git blob |
| --- | --- | --- |
| tests/default_task_domain_owner_oracle.py | 6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3 | 1317755393f171f70a79cfa27a83c77d55811519 |
| tests/default_task_domain_owner_cases.py | 61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1 | 0a0ddbaf0dd3380671fc014eec274d5c081d5af7 |
| tests/default_task_pool_pair_oracle.py | 0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4 | c96dc5e12b33124648e1a16e2d76aa9b3bc0481e |
| tests/default_task_pool_pair_cases.py | e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85 | 0d3031ef96f8ddeb2aa21f984509cc8d4493cb5e |

The host source/Git closure must contain these files, both new model/case files, this document, and the original subject/provider/ABI/build inputs. A loader's direct imports alone would omit the paired-pool fixture dependency.

The fixtures reuse eight independent paired-pool record families and both domains, producing 16 initial context fixtures. They cover full windows, exactly six pages, last-fit windows, 80-page windows, 8/32/2 arenas and module reservations. The design retains config/context/expected-image hashes for every fixture. Pure fixture generation and calls to either Python model are not subject entries, imports, allocations of physical pages or executions of the original providers.

Eighty accepted opaque-data probes delimit the current consumer: 40 changes to context bytes outside the two consumed records, 24 changes to retained map payload bytes and 16 changes to non-prefix module-reservation bytes. Twelve role-rotation chains retain the same six-page set while consistently rotating complete allocation packets and their header roles. These are structural scope probes. They do not re-admit changed firmware, prove original first-fit history, authenticate a protected domain or create a second grant of ownership.

## Designed inventory

There are 4,724 entries: 653 init and 4,071 check. They pass 14,172 root arguments. 6,730 argument occurrences reuse retained actual allocations; the design therefore contains 7,442 distinct allocated roots. These values come from the literal loop structure and are asserted by campaign. They remain designed values until separately executed and replayed.

| Category | Designed entries |
| --- | ---: |
| Sixteen retained init/check/busy/check histories | 64 |
| Every resource order, both slots and low/high resident ends | 192 |
| Full-u64 config header and four base admissions | 228 |
| Full image-receipt and complete-context extent boundaries | 16 |
| All resource pairs, both orientations and two overlap forms | 96 |
| Initial-only generation, 64 anonymous slots, counts and slot | 320 |
| Original owner refusal classes with complete unchanged roots | 56 |
| Entire empty-image boundary bytes and patterns | 44 |
| Every one of the 3,072 canonical table words | 3,072 |
| Both domains, 17 patches and 8 independent flag/address masks | 272 |
| Both domains, 16 receipt words and 3 width masks | 96 |
| Five otherwise valid config changes with an old image | 10 |
| Six complete role rotations per domain | 36 |
| Explicit opaque-context/provenance scope probes | 80 |
| Ordered combined refusal conditions | 40 |
| Fully allocated rejected shapes | 38 |
| Thirty-two seeded complete init/check chains | 64 |
| Total | 4,724 |

The static return inventory is 410 success, 422 invalid (-22), 328 initial-scope (-95), 64 busy (-16), and 3,500 mismatch/owner-I/O (-5). Those numbers are not runtime results.

Retained-root reuse has five explicit sources: 144 occurrences from the 16 lifecycle histories; 288 from 96 resource-layout init/check chains; 6,142 from reusing two readonly roots across the 3,072 single-word image cases; 60 from 12 role-order chains; and 96 from 32 seeded init/check chains. A future harness must use the actual original allocations and outputs. It must never reset a retained root with model-predicted bytes.

The table-word and flag cases change only inactive page-table data in allocated buffers. The original subject code and loaded text remain unchanged. All 38 shape cases allocate at least the declared capacity, including up to eight extra bytes; full-u64 ranges are tested as scalar record values. No nonexistent host mapping, protected page, invalid pointer, deliberate trap, privilege or altered-machine-code execution is part of this design.

## Required native evidence and remaining obligations

Before normal calls, a strict builder must admit the two complete objects, six ABI records and one relocation under the unchanged capacity 24 gate. The full owner object and all three of its exports must remain present alongside both new paging exports. Both complete call graphs must satisfy the unchanged 65,536-byte policy. Existing standalone owner or pool bounds are not substitutes for the new graph.

The harness must retain full source/tool/object/library identities, immutable loaded text, the seed and complete case inventory. It must save each actual return and every guarded byte before semantic assertions. Replay must verify all before/after payloads, allocation tails, guards, original addresses and continued root identities without additional subject calls. The original owner-import path may be attributed by the model, but it must not be relabelled as an instrumented import count.

A successful ordinary campaign would qualify only these private record semantics. Physical backing, actual pointer-to-physical binding, protected pair provenance, unique bootstrap ownership, task identity, cross-task exclusion, CR3/TLB activation, alias lifetime, hardware-modified tables, default VM/usercopy and the final four whole-image stack proofs remain separate. This component preserves the old consumers and does not grant full Linux acceptance.
