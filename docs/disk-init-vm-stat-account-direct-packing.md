# Direct packing of the saved 99-object graph groups

The collector now archives each of its seven selected groups directly from the preserved `run/` files. It does not create the 356 duplicate raw files formerly placed in `groups/`. Every original payload, path, mode, receipt, nested archive, outer archive, and transport check remains represented.

This is a packaging correction for future use. Original run 50187173430 / job 154774827867 remains failed. Both original Python phases returned zero, and the graph result was preserved; the final physical-budget check rejected the output before log export. No linker, compiler, graph driver, Inspector, Analyzer, or native subject was rerun for this change.

## Source relation

Five complete literal patches recover collector `10f3c7cdad97f9d7c94735a1a1a048b05be18371` exactly. The original archive function, phase supervisor, global budget function, and complete export-failure suffix are unchanged. Twenty-eight of the original thirty top-level definitions are byte-identical. The additional data helper reads every selected original through the existing regular-file and safe-path checks, validates its full identity and mode, builds the same sorted USTAR representation, and rereads both the archive and original files. The original workflow is unchanged.

The patch changes two physical count constants and the group-packing portion of `main`. The existing empty `packing_baseline` remains in receipt and closure code with count zero, so prior field names retain their meaning. It does not change source qualifications, executable paths, process ordering, environment checks, or any limit.

| Representation | Original plan | Direct-packing plan |
| --- | ---: | ---: |
| Original logical files including parent | 395 | 395 |
| Persistent raw group copies | 356 | 0 |
| Nested archives | 7 | 7 |
| Outer members | 53 | 53 |
| Output files | 807 | 451 |
| Output plus checkout and setup path roles | 844 | 488 |

The unchanged caps are 96 members per archive, 64 MiB per file, 128 MiB for the complete charged payload, and 24 MiB aggregate encoded log data. Both original supervisors remain 600 seconds; the original graph/linker contract is unchanged. The global budget still includes checkout originals, all seven external setup records, all five original decompressed TAR charges, environment aliases, and both archive layers. Group boundaries do not reset it.

The revised static layout has 405 output identities known from fixed inputs, totaling 47,132,019 bytes. Including the known external and TAR/alias terms gives a 71,465,711-byte lower bound. Forty-six future output identities and four setup streams remain unknown in that source plan. This lower bound is not an actual complete collector budget result.

## Saved-data regression

The isolated regression script was frozen before running. It contains only ten exact generic data helpers, including the new selected-group helper; it does not import the collector, include its process API, or run any archived code. It read the complete original 51,183,262-byte ZIP and all 805 members, checked CRCs and full identities, and reproduced the seven archives from the original 394 pre-parent `run/` files.

All seven complete decompressed USTAR streams were byte-identical to the originals. Every original member name, byte sequence, and mode matched, and all 394 raw snapshots were reread after packing. Local gzip bytes differed under the recorded local Python/zlib environment; those recompressed files are regression data and do not replace the original archives.

All 356 removed copies exactly match their retained original `run/` counterparts and total 40,336,190 bytes. The complete failed ZIP contains 114,730,389 payload bytes. Its charged size, including the original checkout, setup, five TAR, and alias terms, is 139,088,249 bytes. Subtracting only those duplicates gives 98,752,059 charged bytes for the retained saved failed-package data. This calculation excludes the two final parent copies and transport descriptor that were removed by the original failure cleanup. It is not a new CI success or a claim that a future complete output has passed its budget check.

The original pre-export parent remains historical evidence. Its `LOCAL_STATIC_LINK_CHECKS_PASS` value does not change the failed CI conclusion. The original failure log and failure receipt are retained verbatim in this package.

The local data regression returned exit code zero through the execution tool. Its combined output was retained, but separate stdout and stderr were not captured. The package records that limitation and serializes the observed invocation and terminal result after completion; it does not invent separate empty streams or execution timestamps.

## Metadata correction and delivery

Independent review found that the initial catalog retained the old active collector alias. The final catalog changes exactly that alias to the new source identity; all other catalog bytes and all source bytes are unchanged. The first catalog and its exact inverse correction are retained as history.

The package is an inactive source delivery plus a saved-data regression. It updates no refs and starts no workflow. The existing successful link must not be repeated merely to recover its outputs. Original data custody and the existing image review remain separate from any future collector execution.
