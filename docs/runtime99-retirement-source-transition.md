# Runtime99 and owner-v2 retirement source transition

This successor combines published main
`57c37b9d38edb8dc0ff7a35ecb11ddc1320dc055` with the runtime99 integration
candidate `867cf804dc05a6abb68bbec9119936a9112c643e`. Both parent histories
remain. It preserves the main README, the complete owner-v2 implementation and
evidence, and every one of the 522 original runtime99 source inputs.

## Resolved source incompatibility

The original mapping binder admitted only the complete runtime97 boot blob
`4633aec69979a26169df253ffceddad991c1f3f3` (22,996 bytes). Runtime99 uses
`7f2cbc26af44e33a7a0e8a3ed314e70b47ce3755` (24,065 bytes). Both complete
source files were read: their entire data-section-through-EOF tails and all
.set/.equ/.equiv definitions are identical; executable transport differs.

The updated binder retains the original CURRENT_IDENTITY and the unchanged
mapping ABI contract. It admits exactly one of those two complete reviewed
source identities. Runtime97 retains its original v1 report shape. Runtime99
emits distinct v2 source-binding and layout schemas, preserves the original
contract as historical custody and records both previous/current source pins
and reference commits. An unknown full source is refused.

The original basis, relative-layout projection, six source controls, ELF
decoder view, full data/relocation/symbol/stack comparison and five object
controls are byte-for-byte unchanged. Thirteen original helper functions are
unchanged. The only original function edits are source_binding, build and
verify; the build and verifier select the layout schema from the explicit
source variant. Both builds still execute exactly two `as --64` invocations,
for the legacy and actual current boot objects. No HIA compiler is needed for
that standalone layout check.

## Explicit successor identities

The original retirement/owner union has 250 source paths. In this combined
revision, 248 remain byte-identical; two have explicit successors: the complete
boot source and its versioned layout binder. All 175 original imported
retirement source/evidence blobs remain exact. The original runtime99 source
set remains 522/522 exact; its main-only staging paths remain 281/282 exact,
with the single binder successor recorded separately.

The combined source union contains 595 distinct paths. The
[transition manifest](../compatibility/runtime99-retirement-source-transition.json)
pins both original integration manifests and the two successor identities.
The [successor checker](../tools/check_runtime99_retirement_integration.py)
verifies the complete union and original imports:

```sh
python3 -I -S -B tools/check_runtime99_retirement_integration.py
```

This command checks source bytes only. It executes no assembler, HIA compiler,
native subject or guest. The original staging manifests and checkers are
unchanged and remain tied to their earlier exact source boundaries; their
historical requirements are not silently reassigned to this successor.

## Required execution

The unchanged owner-v2 workflow is admitted by the branch
`codex/hia-owner-v2-ci-runtime99-integration-20261220`. It requires the fresh
complete graph, unchanged seven whole objects/14 exports, the fixed
65,536-byte stack policy, all 18,849 original host cases and independent saved
replay at the new exact commit.

A separate focused layout workflow checks the new source admission, original
source/object controls, both actual ELF64 relocatable objects and independent
saved-report verification. A successful layout check establishes relative
layout compatibility only. It neither executes a kernel entry nor replaces
the native graph/host campaign or the runtime build and guest matrix.

The prior 2,381 owner calls, 18,849 retirement calls and 42 runtime99 guest boots
retain their original source identities. Their reports, source archives,
original failures and separate replay remain unchanged. They are not new
executions of this combined revision. Fresh jobs must be assessed by their
actual statuses and artifacts.

Live physical ownership, workspace leases, hardware alias retirement, zeroing,
current-task authority, activation and full Linux behavior remain separate
obligations. This source transition does not mark the combined graph or runtime
qualified. Full Linux acceptance remains HOLD.
