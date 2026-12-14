# Typed kernel-buffer CI after checker isolation

Exact source `a8dad10577216e929e19b9bddf244d01f81349b6` passed [run 49359961646](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961646), [job 151904004244](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961646/job/151904004244). Actual execution was **2026-12-14T18:25:35Z–18:27:33Z**, conclusion **success**.

## Actual results

The original receipt records **745 ordinary subject calls**, **27 subjects**, **37 complete original objects preserved**, **7 compiler refusals**, **68 source inputs reread**, and **630 retained artifact files reread**. The separate signed-normalization observer passes **3 accepted and 5 refused decode-only cases**, with zero subject instructions executed.

The four-generation reproduction gate passes with the unchanged **912902-byte** compiler, SHA-256 `b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a`. The qualification report is **110338 bytes**, SHA-256 `ff52f8be786cccfd724635a2e50cc7f9a40ad9d38c190258e02dfed8544e6f86`. The earlier local run and source423 CI are separate observations; their counts are not added here.

## Explicit checker separation

The canonical `tools/check_disk_init_boot_stack.py` is restored exactly to released blob `21dc285a6edaff200e0207a59ad6c95a097646c6`, SHA-256 `bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`.

The independent `tools/check_hia_kernel_buffer_stack.py` preserves the full extended checker, blob `e1f11683ef0d0447d31929ecfcceb0a2fc426461`, SHA-256 `9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49`. The qualifier pins both byte identities. The signed helper directly uses the independent module without rebinding the old module or importing a helper with different globals.

All **53 original compact input Git blobs** independently match the frozen source map at this exact source tree. That static comparison is retained in `compact-inputs-restored.json`; compact's separate released workflow run49359961685 has its own result and evidence. No lock, compiler capacity, stack budget or original provider is changed.

## Evidence custody and limits

The original log is **128239 UTF-8 bytes**, SHA-256 `4158132a64a79723118a576f75ce41c8e424ed00e3100855a8400a43eae6c4ee`. All six JSON observations are retained, including the exact receipt emitted at line1324. The reviewer separately read all six repair files and checked their exact tree identities. The complete 68-source and 630-artifact rereads are actual runner assertions, without a claim that this reviewer extracted the ZIP.

[Artifact 16795920719](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961646/artifacts/16795920719) is **17553000 bytes**, SHA-256 `59dc5793172e425825ba3be24d1534d0cbfc2b865627872bd59c469f56c56a79`. Its API identity matches the original uploader log. No ZIP download, member execution or additional subject call was performed by this reviewer.

This is ordinary typed-profile qualification, with **zero guests and zero privileged subject executions**. Ordinary prelink composition, production runtime and full HIA/Linux qualification remain unqualified; full Linux acceptance is **HOLD**. This evidence adds only logs, JSON and Markdown and changes no source, workflow, lock or ref.
