# Independent peer: R3 transition map-frame split

Status: SOURCE REVIEW NO DEFINITE BLOCKER. No compiler, Python model, native subject or guest was executed, and no ref was moved.

Reviewed source commit: 5ffb949cb41a4b6f8d3e46ebb758dc4de36554bf. The parent is eba8e9d4cf5e5ff10b74ca6ebe5066a29e94ce12. Only src/default_task_domain_vm_transition.hepta changes: 79,802 bytes become 80,167 bytes, SHA-256 05cbba4ca28d14fcbe21789a268e05286e8d59b02aeaa2a09def256fca6ecaae.

## Exact reconstruction

The original vt_map is split into a preparation helper, a small coordinator and a finish helper. The entire 862-byte preparation prefix and189-byte context borrow/call/end sequence are preserved. The finish portion changes only the two occurrences of v23 to the u32 parameter status. Hosted JavaScript text reconstruction reproduced both complete source files in both directions. All70 other prior functions are identical.

Function slices include their terminal LF here: original vt_map is2,395 bytes and its suffix1,255 bytes. The author’s2,394/1,254 convention excludes that LF. This is a counting convention, not a source difference.

## Preserved behavior and boundaries

Preparation writes the same four private request words and clears the same32-byte reply before the original map call. The context loan ends before the finish helper reads the parent. The original raw u32 is recorded before the same complete reply/status comparisons. Success and -5 error paths, all existing writes and the order of those decisions are unchanged. The preparation helper returns the old vt_clear value, which is ignored as it was in the original function.

The new source has73 functions,229 blocks,314 calls,82 loans and82 loan ends. There are49 mut_range loans,32 read_range loans and1 full read loan. All6 imports,7 external sites and both exports retain their original declarations and call sites. The complete original map provider, PMM operations, publication and validator functions are preserved.

## Qualification

This review supports the source equivalence of the proposed frame split. It does not establish a new C bound, full static PASS, model PASS or host qualification. The unchanged44 compile /8 gate /15 export build and all fixed stack budgets remain required. ABI/builder/workflow follow-ups must bind this new source explicitly. Prior failures and actual model evidence retain their original source identities.

Files: report.json contains the semantic review; source-inventory.json includes all prior/current function identities and complete exact fragments.
