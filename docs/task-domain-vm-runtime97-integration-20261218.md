# Current versioned VM consumers on the runtime97 source baseline

This batch integrates the existing versioned VM-state, VM-request, VM-transition,
and workspace-memory modules from
`5aa88f2e7bc62535a4417d01729c9884495e2412`. It continues the owner/paging batch
published as `4ffaa776c16b9d037d685e01da283ff5336cc90d`. The local tested base is
`a0fc058ca16a24604ef18551b64af22668ecd19b`; no default-kernel boot source is replaced.

## Integration and concrete fixes

The 45 imported paths contain four HIA modules, four versioned ABI descriptions,
their strict builders, existing models/cases/host harnesses, compile and behavior
workflows, and documentation. All HIA, ABI, builder, model, and case files retain
their original bytes. Thirty-nine imported paths are byte-identical to the origin.

The standalone state and request host harnesses still named the preceding object
family even though their builders already compiled the current frame refactor.
Their exact object guards now name the newly reproduced objects:

| Object | Current complete-object SHA-256 |
| --- | --- |
| VM-state caller | `75fe023fc19e516146b153b2cb0e7d8c90147ab97de467789213f876b688fca4` |
| VM-request caller | `63b7f40f05001e05b9c17c411452a84e354d6c91299ee89bcee7a9bb1bae439b` |
| VM-transition caller | `5f1efa3c73b07f99441f75797fc1131ad5a4846cb3c0d743e6ced405d7614abf` |
| Workspace-memory caller | `eb2c5251d4728ffc08180fd3982a3b566fac63048c0b955b0de3735693113634` |

The current request graph has **seven** relocations. Its host and behavior-workflow
guards now require that exact count. The state and request behavior workflows use
the complete current static verification step already present in their compile
workflows, including the current function/refactor identities. The transition
workflow already agreed with its current compile workflow. Historical results in
the host documents remain historical; appended sections identify the new family.
No identity, stack, capacity, or reread assertion is removed.

Unmodified origin documents that describe a source-only candidate retain the
state of their original publication. The fresh measurements in this integration
record and its exact reports establish the current local qualification scope.

## Fresh strict native results

All four builders completed with `COMPILED`, independently reproduced their
unchanged providers, passed the original capacity-24 native prelink gate, bound
the complete linked texts and ABI metadata, and analyzed every exported call
graph. Their subjects were not loaded or called during these compile-only runs.

| Graph | Objects | ABI records | Relocations | Exports | Required stack / fixed allocation |
| --- | ---: | ---: | ---: | ---: | ---: |
| VM-state | 3 | 11 | 4 | 8 | 65,104 / 65,536 |
| VM-request | 5 | 16 | 7 | 11 | 65,104 / 65,536 |
| VM-transition | 8 | 26 | 14 | 15 | 65,104 / 65,536 |
| Workspace memory | 3 | 6 | 2 | 4 | 35,152 / 65,536 |

The unchanged stack policy includes one call return, a factor of three, and a
4,096-byte reserve. The VM-state initialization path leaves only 432 bytes after
that policy calculation; later composition must be analyzed again rather than
assuming additional callers fit. These are standalone graph checks. They do not
establish the complete physical kernel image's four stack proofs or resident fit.

The runs made 12, 24, 44, and 10 subject-object compilations respectively, including
the independent references. They made 3, 5, 8, and 3 original native gate calls.
Gate execution is recorded separately from subject entry execution.

## Fresh VM-state behavior result

The current three-object state graph completed **4,461 attempted and returned
native calls**: 269 initialization entries, 2,403 current-state checks, and 1,789
candidate-stage checks. The host process and its final `verify_saved` replay both
completed successfully. Its complete raw journal accounts for 6,555 allocated
roots, 2,636 root reuses, 1,110,491,456 payload bytes, and 2,352,896 guard bytes.
Reused roots were retained without resetting them. Replay makes no additional
subject calls.

The original provider paths are modeled from complete returned buffers; provider
entries are not independently instrumented or counted. Native execution uses
fully allocated ordinary buffers. Address-valued record fields remain data.
This batch has zero guest executions, physical-page accesses, active task
switches, scheduler actions, or live mapping publications.

The request and transition behavior harnesses are integrated and source-checked,
but this batch claims only their fresh strict compilation. Workspace ordinary
behavior is likewise not qualified by its compile result. Subsequent batches
must retain their own real call journals and final replay results.

## Commands and evidence

`tools/task_lifecycle.mk` adds the following explicit targets through the existing
Make include:

- `compile-task-domain-vm-native` compiles the three VM graphs and workspace graph.
- `test-native-default-task-domain-vm-state`, `-request`, and `-transition` each
  build, prepare, execute, and replay one ordinary host campaign.
- `test-task-domain-vm-native` invokes those three behavior targets sequentially,
  including when the outer Make invocation uses `-j`.
- `compile-native-default-task-workspace-memory` provides the standalone workspace
  compile gate.

Every target requires a fresh output root and the released native compiler paths.
Both aggregate Make recipes were dry-run checked. Fifteen imported Python modules
and all 51 inline workflow Python blocks were parsed; all three behavior static
verification steps exactly match the current compile steps. No GitHub Actions run
is claimed by these local checks.

Compact exact reports, stack receipts, source provenance, and retention metadata
are in `validation/task-domain-vm-runtime97-20261218/`. Its `summary.json` separates
compile-only results from the one completed native behavior campaign. Complete
cold raw evidence is checkpointed to Library with exact native Library/backing
IDs, hashes, and official-materialization receipts in `recovery-locator.json`.
The prior task/lifecycle and owner/paging checkpoints are recorded there as well.
The checkpoint preserves costly raw output; primary project source remains in Git.

Recover the exact recorded archive version through the official Library
materialization flow, verify its complete SHA-256 and member manifest, and restore
its recorded root before replaying old receipts. Absolute paths are part of the
original custody records; rewriting a receipt to point elsewhere does not qualify
it. Native builders, objects, and current inputs needed by the next campaign stay
local. Signed transfer URLs and completion tokens are not repository artifacts.

## Remaining integration boundaries

The versioned owner set, current state, candidate state, request, and transition
are distinct records. Old full-window consumers cannot be substituted by changing
a magic value or dropping a guard. Candidate-stage admission alone does not prove
the requested delta, physical zeroing, or commit authority.

Default-runtime wiring still needs a live workspace owner and lease, physical
allocate/zero/retain ordering, publication and TLB invalidation, selected CR3 and
TSS/GS ownership, and complete image stack/resident proofs. A logical current or
candidate bank is not an active address space. A transition proposal is not a live
commit. These host checks do not activate `mmap`, `munmap`, `mprotect`, fork/wait,
or two-task scheduling in the default disk-init image. `runtime_qualified` remains
false and full Linux acceptance remains `HOLD`.
