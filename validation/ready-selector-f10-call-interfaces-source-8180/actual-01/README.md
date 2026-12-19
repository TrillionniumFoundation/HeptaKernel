# Original f10 three-call data observation

The new API in source 5492dfa1468c1cad576922962cb775b2b5c219cc was invoked exactly once under recipe 5fabe314616d5c2338aea9678c067b3a86b67804, after ROOT's complete review 40cbfd5c96e839292227101f0bcf39e1cd6fb987 and explicit first-observation authorization. The source-stage packet was already published in b801b5e67ead3a7035aa9e3673669a94a7d6c592.

The original functions.exec call returned “Script completed” with reported wall time 8.6 seconds. This was a V8 data evaluation, not an OS process, so this package does not fabricate an exit code or OS stdout/stderr. The complete BEGIN output, direct completion output, exact observation-driver source and complete API return are retained separately.

## Observed result

The complete returned JSON is 31,955 bytes. It reports all three selected windows, 51 instructions and 327 bytes, with the 400-record/409-edge saved full-function graph bound. The checker derived 76 source slots, checked all thirteen argument qword copies and three result-slot transfers, and retained each CALL's normal-return prerequisite. The f11/f12 result tails forward the complete u64 qword under the stated memory and control-state premises.

Three copied-metadata controls refused the intended defects: an argument-address annotation mismatch, removal of a normal-return condition, and an extra predecessor into a result reload. These controls did not modify any original binary or saved input.

All five complete texts—new checker, pure hash provider, complete HIA source, decoder report and original decoder execution—were hashed again after the call and were unchanged. The three semantic data inputs total 1,643,344 bytes; the full five-text closure totals 1,682,194 bytes. This is an immutable-text recheck, not a claim about new filesystem stat observations.

## Conditions retained

The observation links exact source CALL identifiers/SSA slots with fixed saved instruction windows and structural graph relations. It does not prove earlier f10 computations or path reachability, and does not adopt any callee theorem. A separate normal-return and allowed-write contract remains necessary.

The atomic shared target must additionally be physically disjoint from the complete live parent activation [-1808,16), enclosing argument/result regions and code. Child-only activation isolation does not protect parent locals, output pointer or return controls. The f11/f12 child-span translations are conditional arithmetic, not runtime stack admission.

All mapping, physical isolation, noninterference, normal-access and mode conditions stated in the complete result remain. No decoder/proof replay, compiler, object loader, target, atomic instruction, fence or guest was executed, and no Git ref was written by this agent. This supplies no unconditional scheduler, SMP or whole-kernel qualification.
