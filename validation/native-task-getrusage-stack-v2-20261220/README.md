# Native owned getrusage stack-v2 qualification

The additive source based on main
`2f4781f6f4899a6b0313ff1a7e2df8956489ef38` passes the unchanged standalone
65,536-byte stack policy and the retained independent ordinary-host models.

| Component | Previous required stack | New required stack | Final native subject calls |
| --- | ---: | ---: | ---: |
| Complete owned-page planner | 65,104 | 56,272 | 834 |
| Owned getrusage copyout | 72,880 | 62,416 | 129 |
| Captured-frame owned getrusage | 80,656 | 65,344 | 128 |

The rule remains `3 * (reachable_stack_bytes + 8) + 4096`. Every one of the
eight exported graphs in each composition is measured from its complete
linked machine code. The build has seven unique objects, forming two
six-object production graphs. The original ownership, value-selection,
resource-value and privileged terminal objects are preserved. Both callers
use the separately identified stack-v2 planner. The ordinary graph retains
four objects, eight ABI records, two external calls and gate24 capacity.

The final campaign has **1,091 native subject calls and three compiled
incorrect-implementation calls**. Its 136 nested terminal-double calls are
already contained in the getrusage entry count. It executes zero privileged
terminals, zero guest boots and zero real user-copy operations. The independent
saved replay passes and adds zero native entries.

## Retained files

`complete-evidence.tar.xz` contains the original baseline build, both static
stack experiments, both formal native builds, both ordinary-host campaigns,
the successful saved-readback receipt and all five qualified compiler images.
The final native build preserves 192 exact source inputs, compilation pairs,
complete object and linked-image bytes, native prelink observations, compiler
qualification records and all exported machine stack graphs. The final host
campaign preserves before/after whole roots and allocations, direct planner
traces, explicit ordinary doubles, compiled incorrect implementations and
their observed mismatches.

`manifest.json` records every archive member's size, mode and SHA-256 and the
archive identity. Every member was independently read back and checked after
compression. `summary.json` identifies the accepted source, exact final
counts, stack results, replay status and the retained failed iterations.

The archive retains original absolute observation paths. For fresh
reproduction on another checkout, use the commands in
[the component contract](../../docs/native-task-getrusage-stack-v2.md) with
the qualified producer directories and a new output directory.

## Original unsuccessful iterations

The first static decomposition still required 66,352 bytes for the frame
entry. Its stack report and exact compiled sources are retained under
`experiment1`; the complete source fit only after the ownership call and
active-table scan were separated into sequential functions.

The first host campaign completed the same 1,091 subject observations but
then stopped in its control observer: it compared an extended linker record
to a plain file-identity record. That failure, its source snapshot and every
earlier observation remain under `host-v2-r1` and `native-v2-r1`. The observer
was corrected, followed by a complete fresh build and host campaign. All
seven native object bytes are identical between those two formal builds.
Historical calls are recorded separately and are not added to the final
campaign counts above.

The final records are `native-v2-r2/report.json`, `host-v2-r2/report.json` and
`saved-replay-v2-r2.json`. They establish this exact component stack and host
behavior. Default syscall routing, live current-task accounting, complete
integrated caller/stack ownership and real guest copyout remain separate
integration work. Full Linux acceptance remains **HOLD**.
