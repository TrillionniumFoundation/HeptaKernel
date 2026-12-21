# Current stack proof and normal task-pair guest qualification

The normal task-pair workflow failed before image construction because its copied native analyzer still named the older shared checker. This change copies the current canonical `Analyzer.function` exactly and retains the sole existing stack-neutral `NOT RAX` extension. Its source validator verifies complete function equality and all three exact identities. The REP branch accepts the two Binutils renderings only for the same four exact instruction encodings. No stack budget, margin, HIA source, compiler lock or guest oracle is changed.

The workflow's complete source inventories now contain exactly 179 native, 207 image and 213 observation inputs. These replace the obsolete 175/203/209 totals; equality remains exact. All 213 executed input Git blobs match commit `1f6334269acc12732de71b21c2e3f7856b1e17dd` except the three files published in this change. The full map and exact comparison are retained.

## Fresh execution

Durable operator-host process `1a2994cb648-d253-4459` completed all 14 steps with exit 0 and no stderr on 2026-12-21. Qualified cached Core and disjoint producers were strictly validated, not credited as new bootstrap executions.

| Stage | Actual result |
| --- | --- |
| Exact REP decoder regression | 12 accepted and 32 refused cases |
| Source construction | All 8 normal task-pair inputs |
| Native graph | 3 objects; both original owners preserved |
| Complete images | 8 images, 19 native objects per image, all four stack proofs |
| Independent model preparation | 8 cases; model replay passed |
| PC/Q35 execution | 16 normal guest boots |
| Owner entries / syscalls / completed returns | 120 / 88 / 56 |
| Normal trace comparison | 104 complete rows, 2,850,816 bytes |
| Final protected authority comparison | 20,480 bytes |
| Parent and child memory comparison | 393,216 bytes |
| Mapped status copyout comparison | 64 bytes |
| Restored blocked parents / terminated bounded children | 8 / 16 |
| Saved observation replay | Complete replay passed; no extra guest credit |

The observer also reverified the exact original-provider imports in bound control flow: raw wait 56, terminal plan 56, terminal consume 48 and terminal publish 16. These are control-flow attributions, not additional independently instrumented provider-entry counters.

The operator run uses the already qualified QEMU wrapper at SHA256 `ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6`. Before each process starts, that wrapper verifies the entire captured loader, library, firmware and module manifest and the actual QEMU executable at SHA256 `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`. Reports truthfully identify the invoked wrapper. The GitHub workflow invokes and checks the same pinned QEMU executable directly in its disposable container.

## Evidence and reproduction

Ten gzip files preserve the complete reports, not extracts. `report-manifest.json` records both original and compressed sizes and SHA256 values. `receipt.json` records every command, exit status and elapsed time. The two operator verification scripts retain the semantic preflight and final checks extracted from the workflow, with the explicit portable-emulator path substitution. They do not claim that GitHub's package installation, producer bootstrap, clean-checkout or portable-emulator archival stages ran again on the operator host.

The complete images, loaded objects, memory dumps, serial logs and monitor journals remain under `/home/qq/heptakernel-2a79-20261221/ci-task-memory/source/build/`. They are identified by the full reports and can be reverified there. Reproduce from the repository using `.github/workflows/native-task-pair-normal.yml`; use fresh output directories. The workflow retains all generated files as CI artifacts.

This qualifies the existing bounded normal task-pair fixture. Default runtime wait4, fork, resource reclamation, general scheduling, arbitrary task counts and general usercopy remain outside that fixture. Full Linux acceptance remains HOLD.
