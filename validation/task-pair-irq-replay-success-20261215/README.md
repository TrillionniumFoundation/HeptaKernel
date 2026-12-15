# Complete original IRQ history replay: observed PASS

The dedicated read-only [run 49434449120](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49434449120), [job 152167651714](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49434449120/job/152167651714), passed at source [66c62c72](https://github.com/TrillionniumFoundation/HeptaKernel/commit/66c62c72b0b8aa8f48bc07c876427813477f3ef2). Its API final update is 2026-12-15T01:02:14Z. The complete decoded API job log is retained unchanged as `job.log`: 95,753 UTF-8 bytes, SHA256 `b59d2ea896a115ebd99c945006e93c772a3d921382918c6fb6ea9a88966f0e26`.

## What actually passed

The runner first reproduced the exact original strict-history failure, `('complete trace mismatch', 'p0-s0-e60', 1, 'irq')`, with the original oracle. It then used the revised fixed-QEMU RF model to check all six complete trace rows and the complete post-halt observation. This included actual captured GDT/TSS/IDT bytes, all seven page tables, loaded sections, final roots and register observations. It did not copy RF from an observed hint, ignore RF bits, loosen the full-history comparison, or rewrite an input.

The runner verified all 208 original observation source snapshots, the four explicitly changed model/test/workflow/doc files and all 204 unchanged sources. Every one of the 203 image inputs remained unchanged. Three data-only RF refusal controls were rejected. The six pure history invocations used seven read-only disassembler calls, each paired with a single exact internally authorized spawn. No other spawn, native subject, compiler, emulator or guest was permitted.

The retained text tests passed their four accepted and 33 rejected TR cases, four accepted and four rejected byte-persistence cases, and 23 complete RF model cases containing 12 interpreted instructions per model pass. The final workflow step reread the exact output-file set and every recorded byte size/hash, all declared source bindings, its own four source snapshots, and both clean Git worktrees.

## Execution and replay counts remain distinct

| Quantity | Actual count and scope |
| --- | --- |
| New compilers | 0 |
| New native subject entries | 0 |
| New guest boots | 0 |
| New fault, protected-memory or modified-machine-code probes | 0 |
| Pure history invocations | 6 |
| Read-only disassembler calls / paired spawn authorizations | 7 / 7 |
| Full archived trace rows checked | 6 |
| Owner entries reconstructed from those original rows | 7, retrospective only |
| Completed syscall returns reconstructed from those rows | 3, retrospective only |

The original run is still [49424257729](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49424257729), source `88252d53af14f0663251b775488cfede2f0b786e`. Its original report remains **FAIL**, with **one started guest and null owner-entry count**. Those original fields are preserved. The retrospective seven entries and three returns are new knowledge from replay, not seven new calls and not an edit to the old report.

The new paired-spawn boundary also preserves the prior read-only replay failure at source `025e0a50f8a2f05645f632297e94a1ab67a3ccae`, where CPython raised an audited `os.posix_spawn` after the authorized `subprocess.Popen`. Its original evidence remains in the parent history. The successful run applies the exact CPython-derived one-token pairing; it does not permit generic subprocess execution.

## Evidence custody

`printed-replay-receipt.json` is the exact 1,663-byte JSON payload line printed between the unique receipt markers, followed by its original newline. Its SHA256 is `61e26b43625c9431ef2162fb6351ec5aad939ebc6c8b3a51831eb6ad97b56f7d`. The two printed text-test reports, complete raw run API response, structured jobs/artifacts tool projections, source identities, and the full job log accompany it. `report.json` explains which conclusions come from the printed receipt and which were enforced by the successful final workflow step; it does not invent an unprinted full artifact report.

The runner uploaded all 459 selected output files, including the untouched original ZIP, as [artifact 16828454952](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49434449120/artifacts/16828454952): 74,371,643 bytes, SHA256 `24e5f6c7239e38c32336653df2289ed5f9c80825e1c8ab224aed75c24ebe31cb`. Both the API metadata and upload log agree. The original embedded ZIP remains 74,106,373 bytes, SHA256 `390690b7884bb2749f5b5b546d03d8dac4ab64ea0a62a2dee069a7fb28d56719`.

The evidence writer independently reread nine exact Git source blobs and the complete API log. It did **not** independently download or unpack the 74 MB artifact. Full archive-source/output readback is credited to the recorded successful runner, not to this packaging step. The manifest covers every other file in this evidence directory.

The fresh 16-boot normal matrix remains pending. Runtime, bounded task-pair runtime, default wait4 and full Linux acceptance remain unqualified/HOLD.
