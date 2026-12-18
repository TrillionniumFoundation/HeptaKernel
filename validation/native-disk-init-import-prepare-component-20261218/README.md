# Native HIA import preparation: component checkpoint

`native_disk_init_import_prepare` is compiled and its original host campaign
passes 616 actual calls. This checkpoint adds the four component source files
to the published runtime96 source `f0665c86b066403a75f33e584107eb8c087aa03b`.
Production assembly integration, complete image binding, global stack proofs
and runtime97 guest qualification remain separate work.

## HIA ownership

The function takes one mutable 512-byte runtime view, occupying two machine
argument words, and returns a full u64 status. The complete 64-bit length is
checked before any access. A wrong length returns the u64 representation of
`-22` and preserves every supplied byte. A valid view receives phase 4 at
offset 16, followed by a wrapping u64 increment of the import count at offset
56. The other 496 bytes remain unchanged.

It accepts arbitrary previous phase and count values; phase 3 and a zero
count are not preconditions. It has no imported functions, snapshot call,
filesystem import, privileged operation or device I/O. The production caller
must place it after the original snapshot success guard and before the
original import arguments. This standalone result does not claim that caller
ordering or physical ownership has been qualified.

## Actual component and host results

| Check | Observed result |
| --- | --- |
| Native compilation | Two byte-identical compilations under empty `PATH` |
| Original caller | One ordinary object, one ABI record, zero relocations/imports; 2,454 text bytes |
| Released ordinary native gate | PASS; original 24-object capacity and old locks retained |
| Host calls | 616 total: 608 successes and 8 shape refusals |
| Finite cases | 40 counter/phase boundary calls, 496 preserved-byte calls, 64 carry calls, 8 shape calls and 8 actual-root reuse calls |
| High-word lengths | 3 refusals whose low length bits equal 512 |
| Complete comparisons | 315,392 runtime-root bytes and 39,424 guard bytes |
| Text/source custody | 167 source inputs; original loaded text checked before and after every call |
| Standalone native stack | 1,960 bytes; 1,968 with the external CALL return; required 10,000 under the original `3 × bound + 4096` rule |

The standalone bound has four reachable functions. Complete boot/fault/exit/
callback stack proofs are still required for the integrated image. No native
compiled-control calls, controlled-provider calls, intentional host faults or
guest executions are included in this host campaign.

The component object SHA-256 is
`6e86dcacaace15dede3e3b188abb4590bf19631a035f53b217fc9a5884dc2abb`.
Its original component report is 61,758 bytes with SHA-256
`e85bcda881247c60c599416c2fbe24bb092c4b3b28831b689c5437f607958aca`.
The host report is 214,703 bytes with SHA-256
`15ec21bef42094e176b5ecd68309abee4fc77f910cfb987e4c5e194b89ce6867`.

## Retained provenance

The component job `1a2891e340f-774e-544e` and host job
`1a2891f4729-774e-545f` both terminated with exit 0 and complete durable
streams. Two earlier Git snapshot setup failures remain in `job-records.json`,
followed by the successful recovery `1a2891beccd-774e-543a`. There are zero
remaining launches with unknown outcome in this component package.

`component-evidence.json` losslessly stores seven original reports as
`gzip+base64`, with the complete compressed and decompressed identities.
`component-validation.json` records the original saved-trace replay and source
freeze. `root-readback.json` records independent verification of all four
source files, the seven report byte strings, finite counters, native ABI,
standalone stack and observed terminal processes. These readbacks add no
execution credit.

The complete original component/host artifact archive remains on the original
remote host: 888,688 bytes, SHA-256
`a647f35e0fd509faab1feaa411a05537aa915ca286a59e77ac3bb063aff80995`.
The original packaging reread all 372 members. This checkpoint publishes the
lossless reports and archive identity; it does not claim that the archive's
complete raw contents have been independently exported to GitHub. External
compiler trees are not included in that archive.

`runtime_qualified` and `full_runtime_build` remain false, and full Linux
acceptance remains `HOLD` for this component checkpoint.
