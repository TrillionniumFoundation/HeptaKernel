# Frozen VM accounting analysis source

The final link adapter adds the two independently reviewed accounting objects to the existing 96-object static graph. Its source is frozen at Git blob `8dc8b901bd1d7eb8537f26da782b4b6076e5be19`. This delivery contains source and static review. The latest actually linked image remains the [96-object graph](disk-init-brk-mlock-analysis.md).

## Inputs and intended result

The adapter retains every original object in the same order and appends the disabled and enabled shadow-stack accounting objects. The intended graph contains 98 objects, 109 exports, 93 typed import records and 130 external CALL relocations. It replaces no object and excludes the separate HIALNK01 mapping classifiers.

| Frozen input | Git blob |
| --- | --- |
| Original 96-object graph report | `9e1dcc93f5f396a8a9dec3144058132987bd8074` |
| Independent original graph review | `6d857114f35d187bce1ac84c53fb9787ed4d31fb` |
| Actual four-call accounting compiler report | `2dd1d2a53b93b07ad933cfe7603fb403b3207b03` |
| Independent 197-path accounting review | `b69323ee57dcea5143f225110e3cf474b8031309` |
| Original disabled accounting object | `e33fb50c8ddb60a22c1addafadc5fda410b2b55b` |
| Original enabled accounting object | `3172be28bdb668884edf4176d6b2971aaca3bf3f` |

Both accounting objects are 7,096-byte HIALVW01 relocatables with a readbuf/mutbuf to u32 signature, effects mask 14 and no external imports or relocations. Their compilation and complete archive are documented [separately](linux-vm-stat-account-original-compile.md).

## Preserved tool behavior

The final adapter retains all nine complete helper functions from the original `c490ff44ac3b597cdc7c50505bc92aeeba228325` adapter. Only its main routine and fixed accounting identities change. Four identity substitutions invert exactly to the independently reviewed draft; no other source byte differs.

The sole process site invokes the original 1,861,256-byte ld whose SHA256 is `d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b`, with `-shared --no-undefined -Bsymbolic -z noexecstack -e 0`. The resulting image must have zero entry, no unresolved symbol or relocation and a nonexecutable stack. Every original text byte, declared CALL operand and ordered metadata section is checked against the new image. The adapter includes no runtime entry call.

The [final independent source review](../validation/linux-vm-stat-account-analysis-8180/independent-final-source-review.json) records the exact original compilation evidence and the four-pin inverse. Root additionally compared all nine original adapter functions, all nine retained stack functions and all three retained objdump helper functions by complete text in the [source package review](../validation/linux-vm-stat-account-analysis-8180/root-source-review.json).

## Execution still required

The attempt to refresh all 115 review inputs ended before a process result when the execution transport disconnected. That check has no PASS result. The proposed file-only reviewer is retained as `final-input-reviewer-unexecuted.py`. At this source checkpoint, no 98-object graph invocation or linker process has occurred.

The next execution must first reread the fixed original objects, reports, reviews, readers and linker. After the one original link, its complete output directory must be retained immediately, then independently reviewed. A process with an unknown outcome must be investigated before any retry.

The [five-root stack drafts](disk-init-vm-account-component-stack-draft.md) add the two accounting exports to the existing three requested roots. They retain the original Analyzer, source loader, complete `analyze_roots` function and capacity formula. Six actual identities remain unfrozen, and both drafts refuse incomplete identities before creating output. No five-root stack result is claimed.

The latest actual composed brk/mlock root still requires 82,432 component-only bytes against 65,536 boot bytes. The new accounting sources have not changed that result. Actual caller debt, interrupt and exception nesting, live counter provenance, MM publication and whole-Linux acceptance remain open.
