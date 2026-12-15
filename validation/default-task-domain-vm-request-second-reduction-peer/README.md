# Independent review of the second request stack reduction

## Result and attribution

Complete source-only review found no definite blocker in bed2a3866fc2cdb3492c8a151a2f79ae2524f94a (tree 0278c9a4b92757c1171dfef37a8f9fd2e83fb787). The reviewer read all six complete source/ABI/build/workflow/document files, the complete four provider sources and the original VM reference.

The new caller is 22,688 UTF-8 bytes, SHA-256 a48d77d22c3bc8e250e5a54f2fd1b0866ae83a3f2be9365e0900501a378b2614. Its preceding source-only peer is 9c3b1bcbbb4af457e7ce160b2307b870126f7b14.

After this source review, root separately reported a complete exact-bed2 local static COMPILED result: exit 0, 192 source inputs, all eleven fixed-budget export graphs admitted, with no new producer bootstrap, subject call or guest. That result was not independently executed or read from the local artifact by this reviewer. It does not establish cold full CI or ordinary host behavior.

## Exact source transform

The complete 9ec caller becomes this source through exactly two changes: replace the sole vr_recompute call in vr_validate_finish with its original five offset/length/borrow/call/loan-end instructions, using explicit identifier renames; then delete the complete now-unreachable private wrapper.

All thirty other complete functions are byte-identical to 9ec. Relative to the initial 28-function caller, twenty-four bodies remain exact, three changed in the first reduction, four helpers were added, and one private wrapper is now folded into its sole caller. The new text has 31 functions, 89 blocks, 468 instruction lines, 354 assigned variables, 78 calls and 22 borrowed views.

| Exact range | Bytes | SHA-256 |
| --- | ---: | --- |
| Removed complete wrapper | 387 | 71ec3536c7c389ef5582e0ad92fecad3b593870c547f8b3822ce3544a778da62 |
| Original five-instruction sequence | 203 | 01482947efa513031c2b441b3e1d7447425c6a2fc6aa0bfd9e3dcc6712a208a3 |
| Inlined receiver sequence | 189 | 674bdd35927a0914ba3edb2a4b56947369c64b97a7737cbcd2664902133cf1c8 |
| Unchanged full-u64 comparison/refusal tail | 380 | 8d95f203a48180bf63353b2413b882296fc3bbcb9c1a859ca5c9524c38e6b782 |

The exact map is envelope to q2, current to c2, bundle to p2 and v3 to v14. Both complete forward and inverse transformations match. The ABI's embedded old wrapper also equals the actual complete original source.

The work interval remains [127872,255744), within the exactly admitted 255,744-byte bundle. Its loan encloses the same preparation and ends before the original u64 status branch and full proposal comparison. There is no variable capture, duplicate local definition or removed public/provider export.

Actual current-state admission still occurs exactly once in each public entry after preceding shape/header/freshness admission and before all private preparation. Policy, provider order, first refusals, complete owner/current comparisons, partial mprotect ENOMEM, no-op before generation exhaustion and late private effects remain unchanged. The original shape-error block had already moved to early admission in 9ec; this repair does not remove it.

## Complete metadata and build review

All 27 current new-function identities, 24 original preserved bodies, three changed and four added identities, the removed wrapper and four extracted ranges match actual complete bytes. Public ABI, imported contracts, all root/layout/status obligations and original semantic/helper identities are unchanged.

The builder has 25 top-level functions. All 24 functions other than source_binding remain byte-identical to 9ec, including actual compilation, gate admission, sealed linking, whole text/metadata binding, stack analysis, verification and failure-output handling. Replacing only source_binding with its complete predecessor and restoring the two source/ABI SHA literals reconstructs the entire old builder exactly.

The changed binding requires both directions of the exact inlined sequence transformation, the removed-wrapper identity, the real private callers, exact work bounds and loan-end ordering. Historic wrapper text is sealed by the ABI hash; the builder does not itself fetch historical source. This reviewer additionally compared it with the fetched original caller.

Only the same-HEAD reread/receipt workflow block changes. Header, branch/path guards, setup, five original producer commands, build command, failure preservation and artifact upload blocks are byte-identical. The reread changes add exact inline/removed-wrapper receipt assertions and update counts. All five non-HIA files were inversely reconstructed in full to their 9ec versions.

## Fixed policy and retained results

The whole graph remains five objects, sixteen ordinary ABI records, six external relocations, eleven exports and 5,280 metadata bytes. It retains all four original providers and nine provider exports. The build still requires 24 object compilations (12 state-reference, 2 map-reference, 10 combined) and five original capacity-24 gates.

Every complete export must satisfy 3 * (C + 8) + 4096 <= 65536. The maximum allowed C remains 20,472. No compiler budget, capacity, factor, reserve, CALL debt or Analyzer function changes.

| Revision | Prepare C / required | Validate C / required | Attribution |
| --- | --- | --- | --- |
| Initial caller | 21,192 / 67,696 | 22,120 / 70,480 | Original run 49479035237 / job 152317679676, FAIL |
| Exact 9ec | 20,008 / 64,144 | 20,504 / 65,632 | Root-reported complete local static FAIL |
| Exact bed2 | 20,008 / 64,144 | 20,024 / 64,192 | Root-reported complete local static COMPILED |

Root reported the largest new graph bound remains the original state init, C=20,328 / required65,104, leaving 432 bytes under the fixed capacity. All four original provider hashes remained equal. New caller object SHA: cc891224570f18b37bf254b55dbda61cd5e0a4cf154304661574a60f21ca5c14.

Both earlier failures remain attributed to their exact source. The original API log was independently read and sealed earlier: 170,283 UTF-8 bytes, SHA-256 38cf3819acad71e46d1a5488cd12c9ed4ca8b088ba51d513ece59d522118f5ee, blob 4dc37895c2ff95a5a1bfbf7c6a0ce5f56583e55e. The two local results are explicitly root-reported, not independently repeated here.

## Evidence and limits

report.json contains the complete identity, source-equivalence, call-graph, builder/workflow, fixed-policy and historical attribution findings. source-inventory.json lists the full candidate/predecessor and provider/reference identities. text-inventory.json and source-text-review.js preserve the reviewer-owned text-only signature, CFG, local SSA, effects, loan and reachability analysis.

The reviewer executed no Python import, AST parsing, model campaign, compiler, native gate, subject/provider, physical operation or guest. JavaScript was used only for textual identity and static analysis. No production file or ref was changed.

Full cold CI, ordinary allocated-buffer behavior, physical backing, real current-task selection, zero completion, publication and runtime qualification remain separate. Evidence is saved only in an unattached Git commit based on the exact author candidate.
