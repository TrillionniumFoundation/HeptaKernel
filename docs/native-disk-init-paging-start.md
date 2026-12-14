# Native paging-start coordinator

src/disk_init_paging_start.hepta owns paging call accounting, bounded provider views and status publication. It imports the unchanged native_disk_init_user_paging and introduces no privileged operation.

## Exact roots

The public roots are the existing mutable interval [boot_request, boot_stack), exactly 184,240 bytes, and the existing 32-byte paging_receipt. The mutable aggregate ends at the exclusive beginning of the live boot stack. Physical verification excludes all four active stacks and requires both views to remain in the original writable, non-executable load segment.

| Field or provider view | Startup offset | Bytes |
| --- | ---: | ---: |
| Call count | 272 | 8 |
| Stored status | 280 | 8 |
| Original paging request, read only | 57,264 | 320 |
| Original six page-table pages, mutable | 126,896 | 24,576 |

The receipt is the separate public root. The request includes the original fixed 64-byte header and its physically adjacent 256-byte user-memory claim receipt. The caller copies neither the request nor the claim.

Both public lengths are checked before any write. A wrong length returns u64 -22 and performs no provider call. Admitted calls increment the counter modulo 2^64, borrow the disjoint request and table intervals, invoke the original provider, end both loans, then zero-extend its u32 status to u64 for publication and return. Provider effects remain visible on refusal; there is no clearing or rollback.

Startup intervals [0,272), [288,126896) and [151472,184240) are preserved. In particular, the earlier phase word remains untouched. PHASE 2 stays immediately after successful memory admission and before memory-start: moving it into this later paging caller would change the diagnostic phase on memory-start refusal.

## Native custody and architectural boundary

The ordinary caller and complete original provider form a separately admitted two-object graph with three ABI records and one external relocation, using the existing capacity-24 native gate. The provider source and compiled object are byte-identical to the predecessor. All 86 predecessor objects remain, and only the caller is appended to produce an 87-object runtime.

The executable binder rereads both complete native texts and their resolved call in the ELF64 kernel and ELF32 loader container. Root provenance is separately proved from final symbols, load permissions and the unchanged resident inventory.

The new narrow paging-start binder checks the two root arguments, direct call, complete u64 refusal guard and immediate handoff to the CR3 reload sequence. It does not qualify a particular reload variant. Normal build and verify_runtime still require the strict paging_binding and complete loader-alias lifetime proof, including original CR3 arguments and guards. Six corrupted-CR3 controls preserve the narrow paging caller and preceding memory-start handoff while failing the mandatory normal-image proof. The existing CR3 and retirement refusal campaigns retain their explicit variant boundaries.

## Required evidence

The host campaign is documented in native-disk-init-paging-start-host.md. Its ordinary native-provider observations and controlled C-import observations remain separate from guest page-table/CR3 evidence.

The runtime-binding campaign has 62 rejection controls covering predecessor receipts, source-input completeness, caller arguments and guards in both ELF encodings, complete caller/provider text, CR3 boundary separation, physical aliasing, load permissions, resident extents and active stacks. It performs zero QEMU boots.

The entire linked image must pass the unchanged synchronous stack policy: 65,536 configured bytes, capacity multiple 3 and 4,096 additional reserve bytes. The standalone two-object measurement cannot replace the complete-image proof. The existing guest paging, loader-alias, anonymous-memory and user-process campaigns remain mandatory. Construction receipts continue to report runtime qualification false and full Linux acceptance HOLD.

## Observed complete runtime result on 2026-12-14

[Run 49218973849](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218973849) and [job 151415931112](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218973849/job/151415931112) passed at source [ade4a88994329d67cfa590b4397501e364fc8934](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ade4a88994329d67cfa590b4397501e364fc8934). All 71 requested phony runtime targets completed, with all 75 Python recipe command starts and every target's final PASS retained in the log. The pinned Linux descriptor reference and following positional-provider restoration gate also passed.

The final receipt records **87 native objects**, **86 preserved predecessor objects**, **64 preserved VM objects**, **405 source inputs**, and complete-image required stack **65,056 bytes** under the unchanged **65,536-byte / 3x + 4,096-byte** policy. Paging-start produced **62 binding rejection controls**, **201 original coordinator entries** and **17 compiled normal-return controls**. The latter host counts remain separate from guest execution in the complete matrix.

The image SHA-256 is **d76c78aba7e085125d89c64ae3cf592641620a7225e207f2337d77f6c9e37f8f**; the build report SHA-256 is **18765c7a3bf43bc4395fb18c389134f423fc4c69c1091c957f8edbf4d547559c**. The [retained runtime evidence](../validation/paging-start-runtime-20261214/README.md) binds the complete job log, matrix inventory, printed receipts and artifacts. Artifact **16728825787** contains **873,026,568 bytes**, SHA-256 **f7cbdd30397a66ddbd8a2ef438d1b870d8db2f63310976ecc4fd268aec3dfac1**.

This closes the previously incomplete 90-minute attempt for this exact 87-object matrix. Its retry changed only the workflow budget from 90 to 180 minutes. It does not qualify later runtime candidates or complete Linux behavior; full Linux acceptance remains **HOLD**.
