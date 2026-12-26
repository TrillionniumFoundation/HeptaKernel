# Checkpoint 241: HIA selected-request construction

The new closed HIA component constructs the complete 304-byte selected-return request after validating the 1,960-byte aggregate. Success writes all output bytes once, and all ordinary refusal paths precede the first store. Its unchanged gate closure remains available as a separate entry.

## Results and sources

- [Root result](root-result.json) records the implementation and exact qualification boundary.
- [Row map](row-map.json) identifies all canonical code, fixed inputs, complete inverses, reference cases, reviewers and expected results.
- [ABI](../../../compatibility/task-aggregate-selected-request-v1-abi.json) specifies ownership, alias rules, output layout and preserved budgets.
- [Current qualification](../../../compatibility/task-aggregate-selected-request-v1-source-qualification.json) records both exact root reproductions.

Root reproduced the 14,760-check source/reference result and the independent 7,269-check result. The source/reference review's larger check log has a computed identity and was not separately materialized. Its complete returned summary and the full independent result are retained.

The fixture contains 58 successful constructions, 39 ordinary refusals and five pre-entry argument refusals. The planned ordinary SOURCE run has 97 admitted constructor calls and 58 separate gate postcondition calls. This checkpoint does not claim that run occurred.

## Integration work

The old callback consumes a 1,408-byte authority and 256-byte receipt. It requires a versioned consumer for the 1,960-byte aggregate and 304-byte request. The recorded read-only interface audit identifies owner-generation, complete-frame, park/take/rollback and real machine-state bindings still required before default runtime adoption.
