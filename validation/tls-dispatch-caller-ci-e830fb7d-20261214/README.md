# TLS dispatcher caller CI: e830fb7d

[Run 49416735473](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49416735473), attempt 1, and [job 152106153133](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49416735473/job/152106153133) passed for source `e830fb7d304a779e5671df6ce26e3c33dfaa0b02`, tree `29cb1edc4d8cb993d8687b7e9067226f1738c2a6`. All steps succeeded from 2026-12-14T23:12:00Z to 2026-12-14T23:14:12Z (132 seconds).

## Actual result and limits

The exact dispatcher caller was compiled **twice with empty PATH**, producing identical 59,672-byte objects, SHA-256 `cf48c20b608a03105ee55b4073ddd50d09226e3c05b0b2869c06841741585bf2`. The complete text is 55,028 bytes, SHA-256 `50ace2ae5d0ede7e4686846fd19f5ed80f12b9a669544d8e1cbb38c7cb06e62c`. The single original object has **10 contract-9 ABI records, six unresolved import symbols and seven external call relocations**.

The unchanged canonical analyzer measured **20 closed local entries**. The largest recorded closed-entry requirement is 22,624/65,536 bytes, for the completion export: 6,168 bytes of transitive local stack, an 8-byte caller return, then the unchanged multiplier of three and 4,096-byte reserve. This is **not a complete dispatcher transitive bound**: the imported-provider paths remain explicitly unbounded and their costs are not assumed to be zero. The full local entries and every unresolved dependency are retained in `closed-stack-observation.json`.

**The caller was never loaded or invoked:** caller subject/privileged/guest counts are zero. The prerequisite producer performed its own fresh 84-call ordinary transport campaign, retained separately. No real privileged provider object was loaded; no mixed graph was linked; physical/current-task authority, default syscall158, whole-image stacks and runtime qualification remain false. Full Linux acceptance remains **HOLD**.

## Source and frozen-producer custody

All **3,006 input rows** match complete immutable Git trees: 77 project, 1,456 author and 1,473 kernel-checkout rows. This collector independently fetched all **77 project file bodies, totaling 1,870,959 bytes**, and verified their Git blobs and SHA-256 values. All 59 frozen producer inputs exactly match the prior released campaign. The frozen 21,222-byte lock remains SHA-256 `569522343333a3d6be0ddc5a150d4baaa59eeb21307415342e6689326a897c8f`.

Upstream bodies were not all independently downloaded. The original CI receipt's 6,728-file reread inventory, including retained receipt/source files, is preserved in full; it is not a claim that this collector downloaded each artifact member.

## Exact original evidence

| Item | Bytes | SHA-256 |
| --- | ---: | --- |
| Complete decoded job log | 4113514 | `bade42f7dd2bd41e2598a5dc06238fb14f123290033b8137a2dc2ccb32a57369` |
| Exact printed CI receipt plus LF | 3964588 | `00655f0e36a4de5e5bb3339871cc72d3c610577b7035a817e73b6e15fbd52e9a` |
| Actions artifact 16820876453 | 35916255 | `e846959d145876cc4afd9ed955d8854ea470bd00c76678ff51ad58d42f357cf0` |

The receipt was printed at log line 1563. All timestamped log bytes are retained. [Artifact 16820876453](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49416735473/artifacts/16820876453) expires at 2026-12-28T23:14:01Z; API and upload-log identities agree. **Its ZIP bytes and members were not independently downloaded or rehashed by this collector.**

The manifest binds all other files. Original metadata, caller object observations, every closed-stack result, source readback, frozen lock, other printed JSON, timings and scoped static review are retained. The collector performed zero compiler, subject or guest executions and moved no ref.
