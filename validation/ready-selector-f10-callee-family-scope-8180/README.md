# Existing family candidates for conditional f10/f11/f12 reuse

## Finding

At fixed commit 101623746bbf761b6a68803fb0393f48c6c2bb0d, the 16 previously declared family source files contain nine relevant modules. Seven contain byte-for-byte copies of all three reference functions. A further module, reserved_compensation, has the complete triple after function declaration and local call-target renaming. idle_compensation contains only the f12 counterpart. The relevant set therefore differs from the earlier six-object f31 set.

The nine modules already have complete original object identities in the saved compiler-pair table 3048d8cf6c03fa19575f60bb1dedd97a39c1383e and the 138-member archive recorded by a15b5e7883fc84c66d4225d1720b3b823c594941. They total 476,296 bytes for one object set. This inventory does not recompile, extract, decode, load, or execute those objects. Their new f10/f11/f12 machine bindings remain to be established.

## Whole source correspondence

All 16 complete current source files, 628,209 bytes, were retrieved at the single commit above and matched the final overlay identities in a165e53d4db6403de0b8f88ae6e817b2f03a1f6d. A bounded text partition covered every function through its complete end line. The recorded original function offsets and identities were checked against those complete bytes. The 25 relevant function bodies then matched the reference after only the explicitly recorded declaration/call-target name substitutions. No SSA identifier, guard, arithmetic literal, branch, statement order, parameter, result, or effect was altered or evaluated.

Reference complete bodies in src/x86_native_stack_bounded_dispatch.hepta:

| Role | HIA function body | Bytes | ABI |
| --- | --- | ---: | --- |
| f10 caller | 387f0dac2588676c318e9761d266f2eb48bfa1ca | 2,168 | six u64 parameters, one u64 result |
| f11 compensation | 8bba145527f2972924150e4f396132d20e67c4b9 | 2,657 | five u64 parameters, one u64 result |
| f12 idle/block compensation | d2ca96708288209b36773c066e6fdb644f098555 | 3,613 | five u64 parameters, one u64 result |

All three retain effects privilege, atomic, read, write, and trap. Every relevant module also contains exactly the reference f38/f39 helper bodies, with the same local names. The complete source body identities and every necessary name substitution are in scope-and-binding-inventory.json.

| Module | Corresponding function names | Source Git blob | Original object Git content identity |
| --- | --- | --- | --- |
| dispatch_compose | f10 → f10, f11 → f11, f12 → f12 | 7dfb73ff5862e8bb52743274820b8af36625cbf5 | dbb8d075d7c962a9d92c776471139664b527429e |
| dispatch_failstop | f10 → f10, f11 → f11, f12 → f12 | ce006809b65d2b8f51b3abcfd1fb3cb95e7f38c6 | beeeb17d391aac24371acab15c516d00fd8d48aa |
| frame_content | f10 → f10, f11 → f11, f12 → f12 | a8d56c45715cb26af2b03441f41029177bcaabbe | 341db744f5176e2455e7fc8ceb3647c8b29b0cc3 |
| idle_compensation | f0 → f12 | 8ddaf43736f244d94782661d044a41f78b887597 | 1a70f5f63ad45c9970f529eaf97f74bdb68cf0b6 |
| reserved_compensation | f0 → f10, f2 → f11, f4 → f12 | 574d30f973e47ae6a3259e565b92ab99b2b45c82 | 05c67498e3e06cdad1e5ef929b7442f60e614c0b |
| restore_select | f10 → f10, f11 → f11, f12 → f12 | c9e3482dabcacd92167bebcd34f6fc90fe4f256f | c782c962869f30f7ac215d8603dff5128c61bd2d |
| rollback_compose | f10 → f10, f11 → f11, f12 → f12 | e014856779b4f36a557de5aa940eb79acdb76fba | d7c7e7c75b70e36e57d93a25c3463620d51559b7 |
| stack_bounded_dispatch | f10 → f10, f11 → f11, f12 → f12 | d4de068775008199b30699cd89f756220d5b8f6a | ee8035b0ebab314f02a2bfa7f262f80721dd24bd |
| terminal_dispatch | f10 → f10, f11 → f11, f12 → f12 | 6b681b7140dccdf55313889c8a217e722f76010d | ac91ad196c94de40d7d221d5d9171cfc056a1ff6 |

The seven exact triples include the reference stack_bounded_dispatch itself. reserved_compensation requires f0→f10, f2→f11, f4→f12, and the two corresponding call-target substitutions in f0. idle_compensation needs only declaration f0→f12. No broad renumbering or semantic normalization was used.

The excluded family modules are dispatch_policy, idle_select, ready_bitmap, ready_claim, ready_exchange, reserved_policy, and running_block. Within this fixed universe they have no complete matching f10/f11/f12 body under these restricted substitutions. This is not a repository-wide search.

## What is fixed, and what is still missing

There is no missing whole source or object content identity among the nine relevant modules. Each source identity agrees with its saved compiler-table source. Both archived output members for every pair have the same complete object identity. The inventory includes original text and export identities, report pins, and both archive member paths. An object content identity is not a claim that a standalone raw Git blob was uploaded or that a historical local path still exists.

The new gaps are entry and machine-data bindings. The old f31 report covers f31 and helper slices in six modules; it provides no complete f10/f11/f12 relation. In particular, rollback_compose, reserved_compensation, and idle_compensation were outside that six-module set.

The canonical saved intervals are f11 [18083,20002), f12 [22013,25073), f10 [25073,27612), and helper [70373,72371), with f39 beginning at 71924. Their combined code length is 9,516 bytes. The corresponding saved counts are 334, 505, 400, and 328 instructions. Those are reference facts, not assumed candidate positions.

A complete triple uses five cross-function CALLs: f10→f38 at 27047, f10→f11 at 27404, f10→f12 at 27530, f12→f38 at 23659, and f38→f39 at 71764. Any future transfer must validate these under an explicit address mapping, along with every internal branch and normal return continuation.

## Finite next source/data task

1. **Fix the current bytes.** Obtain only the nine complete original object pairs and their fixed source/receipt inputs from already preserved data. Verify whole object identities, complete canonical ELF section layout and .text identity, pair equality, and exact source association. If archive restoration is necessary, use a new bounded data-only reader that validates the entire fixed archive and never executes a member. No compiler is needed.

2. **Bind private function entries and complete intervals.** Start with the seven exact-source triples, including the reference. Establish candidate entries, frame prologues, complete f10/f11/f12 intervals, and the full helper pair. Do not infer layout from source equality, and do not treat a substring occurrence alone as a caller-entry proof. A byte-pattern search may locate candidates; the actual direct CALL targets, complete function ranges, source/compiler receipt, and ABI boundaries must agree.

3. **Reconstruct every byte under a small address map.** Build an injective map from the five reference function intervals to candidate intervals. Internal displacements must preserve their mapped instruction targets; each of the five CALLs must reach the mapped local callee and have the mapped continuation. Compare all bytes, allowing only the exact proven relative-operand bytes to differ. Reject unexpected instruction, constant, slot, flag-producing, or memory-operand differences. Check complete coverage of all saved raw rows and edges, not selected examples.

4. **Prove the transfer's data conditions.** Verify that the saved instruction model has no unhandled RIP-based data or exposed code/return-address observations. Ordinary data registers, full u64 values, stack cells, private child activations, output cells, and atomic target values must retain the same relation. Return-address/control cells require their explicit address mapping and normal return assumptions; CET and exceptions remain exactly within the existing stated boundary. Code-location equivalence alone does not prove physical separation, normal memory access, normal primitive/fence completion, or absence of interfering writes.

5. **Keep public f0 wrappers separate.** reserved_compensation exposes its f10 counterpart as f0, and idle_compensation exposes its f12 counterpart as f0. Their saved ELF export points at a wrapper. Before claiming the exported entry, separately bind the wrapper's arguments, result, stack allocation, control cells, and call into the matched private body. Without that evidence, any transfer statement remains conditional on entering the matched private machine body with the existing internal ABI.

6. **Join the unchanged conditions.** After the preceding data checks, formulate the relocation argument for the complete saved f10/f11/f12/helper relation. Preserve the 26 unreduced conjunctions, full-u64 witnesses, ordinary and nested-helper write footprints, and original strong premise lists. Preserve the distinction between ten active original caller premises and all thirteen historical sentences; do not reintroduce discharged behavior as an assumption. The current composition result 0163d582c8250b043c70cc1c7c9c393d8925147c has its own original execution e8c18dac3eb332e6c0ebded496e69e8561aafe8b and independent actual-review process. This inventory does not replace that process or claim a mechanically formalized relocation theorem.

This plan is limited to fresh saved-data binding and a written conditional argument. It creates no new HIA/compiler/native/guest workflow and supplies no execution admission. Product entry reachability, CAS/IRQ behavior beyond explicit assumptions, live mappings, concurrent scheduling, and full-system qualification remain outside the result.

## Preservation

scope-and-binding-inventory.json records the complete fixed source and existing-object list, exact function-body substitutions, reference spans, current snapshot, missing bindings, and source/evidence identities. Its full source-body checks were ordinary bounded text/hash comparisons in V8; no earlier checker, decoder, semantic engine, compiler, or target was called. No source file or repository ref was changed.
