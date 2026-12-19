# Callback dispatch: completed local qualification

The unchanged production component at source commit `700684fd` passed its native build and host campaign on 2026-12-18. The [local summary](local-summary.json) records exact source, compiler, object, stack and execution identities. This is local execution evidence; it does not claim a completed GitHub Actions run or a qualified guest runtime.

## Observed result

| Population | Completed native dispatch entries |
|---|---:|
| Ordinary calls with guarded roots, including correct-caller control witnesses | 885 |
| Protected or null root refusal/bypass calls and guarded read-only frame calls | 232 |
| Separately compiled incorrect HIA callers, all detected after normal return | 8 |
| Total | 1,125 |

The original finish provider is invoked 261 times, including 203 admitted shape calls. The controlled C provider is observed 154 times in correct-caller tests; those calls receive no original-provider credit. Five calls reuse the same live allocations. Ordinary trace replay checks 594,720 payload bytes and 113,280 guard bytes, with complete before/after byte images retained. Independent replay adds zero native calls.

The native graph has two HIA objects, three ABI records and one external call under the original capacity-24 gate. The caller text is 997 bytes. The original finish source and ABI specification remain byte-identical, and its independently qualified object is shared with the new graph. Caller object SHA-256 is `8fef3e8d4596cf3ddf0293857849c1c82d7e3d6bd3ef789a8eada55d70906a8d`; provider object SHA-256 is `f272dd478eaf856f9ac1f1a0e0e08f0a7a4b2a6ecc5159598efeb92284d58985`.

The complete standalone export bound is 3,352 bytes. The unchanged stack rule requires `3 * (3352 + 8) + 4096 = 14176 <= 65536`. The actual callback runtime stack still requires its separate full linked-image proof.

## Source and archive custody

[source-state.json](source-state.json) binds all 171 executed source inputs to exact source-commit Git blobs and their saved run snapshots. The successful build and host reports are retained unchanged after decompression in [native-report.json.gz](native-report.json.gz) and [host-report.json.gz](host-report.json.gz).

[complete-evidence.tar.xz](complete-evidence.tar.xz) contains every original file from both native build attempts, both host attempts, the exact Core and disjoint compiler output directories used, and the local execution of the focused workflow's final receipt body. It includes sources, both empty-PATH compiles, the unchanged provider receipt, gate/link outputs, all controlled native objects, full guarded roots, protected-page images, random seed and attempt journal. System compiler/linker binaries are identified by hash in reports; this archive is subject evidence rather than a container image.

The archive is 2,402,476 bytes, SHA-256 `520f89fc60763d9ea97b44ba849ef8ef78f769f454b041535caf2c68ce094e68`. All 1,312 archive members were streamed back and compared by size and SHA-256. All original input files were reread unchanged. [archive-manifest.json.gz](archive-manifest.json.gz) retains the complete member list; [archive-evidence.py](archive-evidence.py) is the exact packaging script. Packaging and saved-data verification execute zero additional native subject calls.

The focused CI definition in commit `5fbe8348` bootstraps only the pinned Core, kernel and disjoint profiles. Its Make target was dry-run locally. Both inline Python bodies parse, and its exact final receipt body completed locally against the saved successful native/host artifacts with exit code 0 and empty stderr. This local receipt execution does not claim that checkout, bootstrap or the full GitHub job ran locally. The archive contains the exact workflow bytes and receipt script/stdout/stderr.

## Preserved initial failures

The first native build compiled, linked and measured the correct component, then failed a verifier assertion because the verifier assumed import-before-export ABI records. The original compiler emits export-before-import. The final verifier checks that exact emitted order. [first-native-failure-report.json.gz](first-native-failure-report.json.gz) preserves the original failed report and its source snapshots are inside the archive.

The first host attempt completed 877 ordinary cases, three correct-caller witnesses and three detected incorrect controls. It then failed while compiling the fourth control: replacing a conditional branch with an unconditional jump left a block unreachable, which the unchanged compiler rejected with exit code 2. The corrected test preserves the control-flow graph and changes the collision refusal's result to the wrong terminal action value. Production HIA, ABI and original provider were unchanged. The complete second campaign passed all eight compiling controls. [first-host-failure-report.json.gz](first-host-failure-report.json.gz) and the archive retain the failed attempt without reclassifying the compile refusal as a detected semantic control.

## Scope

Full64 nonterminal diagnostics, original low32 bridge classification, root-free terminal/error paths, exact full64 action-collision refusal, original-provider publication, shape admission, guard preservation and provider-effect preservation are qualified by this host campaign. Host terminal-state checks do not observe intermediate publication order, establish atomicity or prove physical pointer provenance. Guest executions and privileged host executions are zero; runtime qualification remains false and full Linux acceptance remains HOLD.
