# Thirteen component roots for the VM accounting graph

This is an inactive source package. The driver is `tools/check_disk_init_vm_stat_account_thirteen_component_stack.py.in` (Git blob `fce72e76fc68e31a61a9217339d3bd02cd4cd9d5`). It prepares one future saved-data Analyzer invocation for the new 99-object graph. No candidate Python AST, HIA source, compiler, linker, objdump, Analyzer, native entry, guest or CI has been run to prepare this package.

## What changes

The baseline is the original bound 98-object, five-root driver `675627d92902dfaa5cec6df5d19e99d962eddce7`. Four complete literal patches replace the header, `verify_link`, the data-binding portion of `read_disassembly`, and `main`. They reproduce the candidate and reverse to every original byte. Nine complete functions remain byte-identical, including the ELF byte reader, relocation reader, original loader, and complete `analyze_roots` body. The full instruction decode loop also remains unchanged.

The original Analyzer is `21dc285a6edaff200e0207a59ad6c95a097646c6`; its verified loader is `6e9e75f1a4e3293e481e36c28636c350fd8a39bc`. The original policy is `69d99ca24efd3b8eae23675a713657bfe5342869`. All three remain intact. The future supervisor must retain the original 600-second outer process limit; this driver does not create a subprocess or introduce its own replacement timeout.

## Requested entry points

Every entry below must be present in the same new linked image and must receive its own original-Analyzer result.

1. `native_disk_init_brk_mlock_admission`
2. `native_disk_init_brk_mlock_syscall`
3. `native_linux_may_expand_vm`
4. `native_linux_vm_stat_account_shadow_disabled`
5. `native_linux_vm_stat_account_shadow_enabled`
6. `native_disk_init_shared_anon_init`
7. `native_disk_init_shared_anon_syscall`
8. `native_disk_init_brk_syscall`
9. `native_disk_init_vm_frame`
10. `native_disk_init_anon_init`
11. `native_disk_init_brk_data_syscall`
12. `native_disk_init_vm_account_stage`
13. `native_disk_init_vm_account_commit`

Private publish, preparation and commit helpers are traversed through the original machine call graph from these entries. No private helper is invented as an exported root. The old five-root success is historical evidence for its exact old image; it does not qualify the replacement VM or the additional entries.

## Original capacity rule

For each root the driver requires the original incoming call return-address allowance of 8 bytes, the original multiplier of 3 and the original 4,096-byte reserve. It checks the exact arithmetic:

`required = 3 * incoming_call_inclusive_bytes + 4096`

All thirteen required capacities must be at most the original 65,536-byte boot component capacity. The report retains each measured incoming depth, required capacity and signed margin. A negative margin makes the run fail. The Analyzer's original internal 262,144-byte exploration bound is retained; it is not substituted for the 65,536-byte acceptance gate.

The complete original `analyze_roots` function contains historical reporting literals for 130 linked CALL operands and `all_96_objects_byte_bound`. After verifying its original output and the independently bound new graph counts, `main` changes only those report labels to 136 and `all_99_objects_byte_bound`, and records the correction explicitly. No traversal, instruction allowlist, frame arithmetic, recursion rule or policy is changed.

Source frame estimates are planning evidence only. In particular, the prior 7a955 and 2378 source chains exceeded the policy at 71,440 and 66,064 bytes respectively; those failures remain historical HOLD evidence. The later b109 source estimate of 65,104 bytes is also not an actual thirteen-root result and is never consumed as acceptance data.

## Exact graph lineage

The graph source interface is `eb718695e37084774e633c9c7ec402a54d108b6e`, schema `heptakernel.vm-stat-account-linked-analysis-graph.v1`. The acceptance driver preserves the original parent98 report and independent image review and requires exactly 97 retained objects, one replaced VM object and one appended transaction object. Expected totals are 99 objects, 111 unique exports, 96 import records and 136 external CALL relocations.

The new VM source is b10942238a89053b0f0e9d1beb08f600d7f0525f. The transaction source is the two-token SSA repair e6850b0382555fde44ed9669895bf5b385f4fdbf. Its predecessor's empty-stderr exit2 is preserved; the source-level duplicate-definition explanation is not claimed to be an observed compiler diagnostic.

For each new object role the driver requires a real original-e8f double-compile report, its complete 17 pre-report files, both complete object stdout streams, empty stderr streams, exact configuration and workflow, the original compiler and helper inputs, and a separate actual object review. The agreed actual object-review schema is `heptakernel.vm-account-original-e8f-object-independent-review.v1`. Static source reviews cannot satisfy that gate. Each actual report is tied to its exact source commit, run ID and attempt.

The new graph's 56 original snapshots retain their relative directories. Both original executable compiler snapshots keep mode 0500; the other graph copies use their exact reported mode. The driver reads all 159 graph artifacts including the report, independently checks linked sections, symbols, CALL operands, concatenated metadata and object text, and rereads every file and mode before PASS. All old terminal bytes remain bound to the parent graph.

## New Inspector prerequisite

The old 98-object disassembly cannot be reused. A new Inspector adapter must make one original read-only objdump observation of this exact new image with the original tool, argv, empty PATH, C locale, and original process limit. Its complete stdout and stderr must be preserved, together with the image, original objdump copy, observer source, graph report and independent graph review.

The driver accepts only the separately fixed new Inspector schema, original report hash, observer source identity, and object-map field. These slots are currently None. The unchanged decode loop requires contiguous coverage of every byte in the linked .text and preserves the full decoded-instruction JSONL transcript. It continues to trust the original recorded objdump rendering for ordinary instruction semantics; this package does not assert a new full x86 semantics proof.

## Gates and future restoration

All new graph, image, object, actual-review, run, configuration, workflow and Inspector qualification slots remain None. They are checked before creating the output directory or loading the original helper. A later literal binding needs its own complete inverse and independent review.

The acceptance plan gives a proposed 172-file input tree: 159 original graph files, five separate driver/helper/Analyzer/policy/review files, and eight complete new Inspector files. The decoded transcript adds one ledger row under that isolated layout; the final report is a further output. Those are planned paths only. No actual byte total, runtime inventory or success count is claimed. The old template's own source identity in the plan is explicitly not a future bound-source identity.

The CLI keeps the original seven arguments. Output must be a fresh directory separated from every input root. The original failure handler preserves a complete FAIL report and any secondary write failure. The future supervisor must retain the original saved-data boundaries and complete output transport; this package does not activate or dispatch it.

## Qualification boundary

A future PASS will qualify these synchronous components against this exact original policy and byte-bound image. It will not qualify assembly caller debt, interrupt or fault entry, a live MM, runtime counter capture, publication, memory safety, a whole boot stack or a whole syscall stack. Those fields remain false or HOLD.

The source-reference catalog contains 23 full-byte reads totaling 2,312,932 bytes. This includes a fresh exact-commit base64 read of all 885,855 original compiler bytes. Its scope is source lineage, not a claim that future artifacts have been generated. The separate original capacity correction records the unchanged compiler's independent 128-function and 64-import tables; it does not enlarge either table.

## Delivery

The package contains this document, the inactive driver, full four-patch relation, fixed source catalog, explicit input/acceptance plan, author observations and delivery manifest. Source-only author observations are not an independent peer approval. No remote ref is updated by the author.
