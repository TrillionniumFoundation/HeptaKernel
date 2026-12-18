# Compile-only qualification of the default-frame authority

This workflow qualifies construction of the ordinary HIA caller and its complete original wait-provider graph. Its only success status is **COMPILED**. It does not load the subject library, call any of its twelve exports, boot a machine, perform a live task switch, or establish default Linux wait4/exit support.

The source contract remains [native-default-task-authority.md](native-default-task-authority.md). An actual CI receipt must belong to the exact checked-out GITHUB_SHA; authoring this workflow or passing source review supplies no execution credit.

## Preserved producer boundary

The narrow push trigger is codex/hia-default-task-compile-*. An explicit workflow dispatch can select a reviewed commit. There is no main or pull-request trigger.

All five existing producer paths run unchanged, without optional HEPTA_HIA_ selectors:

| Producer | Fixed upstream and output |
|---|---|
| Core | Hepta f33d8da316de8fdf27b504371f1a5310997ff548; build/core-compiler/native-compiler |
| Kernel | Hepta 565ee9bb13c06e6aaf748611747617379b76c4c2; build/kernel-compiler/compiler-rebuilt-2 |
| Borrowed views | Original bootstrap_hia_link_views.py; build/link-views-compiler/compiler-rebuilt-2 |
| Subviews | Original bootstrap_hia_link_subviews.py; build/link-subviews-compiler/compiler-rebuilt-2 |
| Disjoint views | Original bootstrap_hia_link_disjoint.py; build/link-disjoint-compiler/compiler-rebuilt-2 |

The three borrowed-view producers use the original fixed Core checkout and reproduced kernel producer. Every original lock, qualification and preserved input remains mandatory. Checkouts live under the existing ignored .toolchain directory; no ignore rule is added and other untracked changes still reject the job.

The unchanged producers and native cap24 gate retain their own original native loaders. This is not a claim that the entire job has zero CDLL uses or zero native compiler execution. The three-object subject library alone is never dynamically loaded or invoked.

## Exact graph and static link

The builder compiles all three source files twice with PATH empty and requires identical bytes. It preserves the complete raw-wait4 object f557704e5670b4948b1383f26308d6e42bf80cb60e1c2918e82f83b0d7e68450 and terminal/wait object dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb.

The fixed graph is three objects, sixteen ABI records, four external relocations, twelve exports and capacity twenty-four. Seven exports belong to the caller; all five original provider exports remain. The native gate consumes the sealed original object bytes and must return its complete original accepted packet. No synthetic gate acceptance or ordinary metadata is substituted.

The static-only link reuses the original sealed-object snapshot, gate loader and gate-call function. GNU ld receives those sealed descriptors with the original shared/Bsymbolic/no-undefined/noexecstack flags. The builder checks the final ELF header, absence of undefined symbols and dynamic relocations, every complete object text with only its declared rel32 fields resolved, all twelve export symbols, disjoint text intervals, and complete ordered metadata sections. Metadata is exactly 5,216 bytes: 3,232 caller, 672 raw-wait4 and 1,312 terminal bytes, with no extra padding or section bytes.

The former generic subject observer loaded even an empty-vector library. This builder does not call it. Subject file bytes are reported as static linked text, not live process-memory observations. The unchanged gate's actual loaded-text receipt remains separately attributed to that gate.

## Fixed stack proof and custody

Each of the twelve full export call graphs is analyzed independently from the final linked ELF. For a measured transitive bound P, the standalone requirement remains:

    3 * (P + 8) + 4096 <= 65536

The additional eight bytes are the outer CALL return slot. The published factor, reserve, capacity and old analyzer are unchanged. Missing returns, unsupported instructions, recursion, indirect calls, alignment errors and excessive bounds still reject. No previous task-pair bound substitutes for the new complete graph.

Boot 65,536, fault 16,384, syscall 262,144 and IRQ 262,144 remain the future full-image reservations. This job does not qualify an architectural task handoff, physical CR3/TSS/GS/TLS provenance or complete image entry paths.

Before the producers run, the job records the exact component source closure, workflow and this document, tool identities, both clean fixed upstream checkouts and repository HEAD. The final receipt rereads the same sources, all producer outputs and reports, both copies of each compilation, gate input/output/workspace, every admission artifact, complete linked text/metadata, stack results, tools and clean HEAD. No previous subject report or cross-run writable cache is imported.

## Failure preservation and receipt

Each producer and the component build retains its exact command, return code and complete stdout/stderr. The builder keeps its initial FAIL report, completed-object rows and already-written sources, objects, gate packets and static-link attempt. Every output directory is new; retrying does not overwrite prior evidence.

The always-run evidence step inventories whatever actually exists, including partial or failed output. The always-upload step includes every complete producer directory, component directory, command records, source snapshots, environment and receipt. A missing success receipt remains missing and never becomes a success count.

Only after all five original producers, three identical pairs of subject compilations, native admission, static link, twelve stack proofs and complete reread succeed can the same-HEAD receipt say COMPILED. New-subject entries, original-wait-provider entries, privileged-subject entries and guests are zero. Runtime, default wait4, fork, reclamation and full Linux closure remain unqualified/HOLD. No normal-behavior, old shape/fault, protected-memory or modified-machine-code campaign is added.
