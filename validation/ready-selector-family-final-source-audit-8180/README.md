# Fixed-scope ready-selector source audit

The new source-data audit observed 23 baseline internal legacy-selector call sites and zero after the nine-source overlay. It covers 21 complete HIA sources: 16 family files, three named composition dependencies and two canonical ordinary-library references. This is not a full-repository scan.

Baseline commit: b023b3b7283573add5509332015da4d2c583e63d. Candidate manifest: 6f465bd24303b1810e411f3917b417cd0e8539a8. A separate complete Git tree binding confirms all 21 after-state source identities at production commit 57031d4eb1fe9dcb3199d850dfcc03eda973fb8a.

| Relation | Baseline | After |
| --- | ---: | ---: |
| Functions | 276 | 282 |
| All explicit call edges | 305 | 308 |
| Retained legacy selector definitions | 38 | 38 |
| Retained public legacy reference exports | 3 | 3 |
| Internal legacy-selector calls | 23 | 0 |
| Family canonical private pairs | 12 | 15 |
| Family calls to canonical selectors | 28 | 51 |

The fresh method rescans whole functions, block-local declarations, every explicit call and exports. All 308 after-state call argument/result types and effect relationships pass. Every changed complete file reverses to its original by undoing the 23 call targets and removing only three appended private pairs. Original function headers and public exports are preserved.

Complete private bodies match the canonical selector e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c and fls64 provider e14280f013433cae97b001e80c2accbfbb2a4f32 after explicit function/callee name mapping. Their ABIs are (u64,u64,u64)->u64 and (u64)->u32, both with trap. Numeric non-call attributes remain unchanged text.

The public reference functions ready_bitmap::f0, ready_claim::f1 and ready_exchange::f1 remain present and externally callable. Their in-scope incoming call counts are zero. External users were not surveyed.

## Original data and limits

The fresh Node source-data method passed syntax check 0f7aac, then its one invocation completed at original terminal 6cf354: exit 0, 1.815826645 seconds, empty stderr. Its complete 473-byte stdout and 2,048,088-byte result are preserved. All 35 complete inputs totaling 1,430,894 bytes were reread unchanged.

This packet preserves method/contract, 33 complete input snapshots under fixed-inputs/, original terminal records, complete streams and result. The result records all functions/calls, typed relationships, inverses, canonical bodies, reference exports and conservative static graph reachability. The exact local root and original argv remain recorded; inspecting completed evidence does not require replay.

The audit is not a complete HIA verifier, path-feasibility proof, runtime observation or whole-kernel qualification. Matching complete source bodies does not establish compiled instruction semantics. No old helper/test/project method, HIA evaluator, compiler, object, native target, guest or stopped path ran. No refs were written. Machine semantics and external runtime behavior remain separate evidence requirements.
