# Adoption of the eleven ready-selector modules

This commit adopts the eleven exact HIA source blobs in [candidate-manifest.json](candidate-manifest.json), their data-only source remapper, one pure comparison helper, and fifteen maintained test sources. The compiler evidence is already published at commit `009cd062e5248830e24c0c20adf6338991bf41fe`.

The three leaf caller roots are ready_exchange, running_block and idle_select. Eight downstream modules carry their complete inherited functions. Of 194 original functions, 167 remain byte-identical and 27 change exactly one call target. Twenty changed call sites are statically reachable from exports; seven are retained unreachable copies. Each module adds the exact canonical selector/provider pair under private identifiers. Public source headers, exports, existing guard logic and atomic operations retain their original bytes. All 38 legacy selector definitions in the fixed sixteen-source family are retained.

## Completed build and source checks

The eleven original compiler pairs produced 22 successful child compiler exits and byte-identical complete outputs for each pair. The complete source family totals 557,492 bytes; one object set totals 482,744 bytes and 475,550 text bytes. All object exports match, with zero undefined symbols and zero relocations. [The full actual packet](../ready-selector-kernel-closure-8180/actual-01/README.md) retains the complete original inputs, outputs, streams and terminals.

[The test-maintenance packet](../ready-selector-test-composition-8180/) binds 56 object SHA literals to those actual outputs. Nine composition prefixes use the new pure helper; six further test sources change only object SHA literals. Every original assertion remains, the nine runtime tails remain byte-identical, and all fifteen full-file inverse checks pass. The helper keeps the original full source dictionary for compilation and forms separate comparison cores only after checking every private suffix and complete inherited function. A new pure-data check covers fifteen complete composition relations, nine input subsets and ten negative controls. Its first checker-context failure and subsequent corrected successful run are both preserved. The maintained legacy native/guest test scripts were not executed in this campaign.

## Exact-object stack review

The exact new stack_bounded_dispatch object has a conditional fixed-frame bound of **15,136 bytes** against the unchanged **15,352-byte limit**, leaving **216 bytes**. Its largest path through the new selector pair is 11,840 bytes. Independent data review checks all 72,470 text bytes, 12,069 instructions, 33 machine frames and 42 direct calls. The author's complete analysis also checks 12,128 CFG edges, 57 joins, 104 normal return sites, 7,656 direct-frame references and the call-vector windows.

[The analysis](../ready-selector-kernel-closure-8180/actual-01/static-stack-review/) and [independent peer](../ready-selector-static-stack-peer-8180/) state the model: one normal synchronous call, no nested invocation, intact frame control, and caller memory disjoint from the active stack. External pointer aliasing, interrupts/exceptions, nested callbacks, actual stack-region ownership and canaries remain runtime obligations. The historical 196 cases are not inherited.

## Remaining work

[The next source scope](../ready-selector-next-nine-scope-8180/) identifies 23 remaining internal old-selector calls across nine files. This is a fixed source-family relation, not a repository-wide completion claim. These changes add no new native unit, component scope or whole-system gate closure; the indexed component count remains 29 and full Linux acceptance remains open.

[adoption.json](adoption.json) binds the full before/after sources, actual compiled objects, original data checks, independent reviews and remaining scope.
