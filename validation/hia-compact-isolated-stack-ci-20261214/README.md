# Compact released qualification after checker isolation

Exact source `a8dad10577216e929e19b9bddf244d01f81349b6` passed the released compact compiler workflow.

- [Run 49359961685](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961685)
- [Job 151904004568](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961685/job/151904004568)
- Actual job: **2026-12-14T18:25:57Z–18:27:57Z**, **success**.

The actual summary reports **released=true**, **24 compiler entry calls**, **204 ordinary native subject calls**, and **53 source inputs**. The qualifier digest is `f6e2fc566ff79463515213dffc9996ea8d2d83572ed808ec7514d285a80bd5b2`. Four compact compiler stages produce the same **867375-byte** compiler, SHA-256 `cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f`. The subsequent released validation also passes.

## Actual generated lock: complete byte comparison

The workflow prints the complete generated `candidate-lock.json` between explicit markers. This reviewer extracted that original output from log lines 1620–7015, removing only the per-line GitHub timestamps and preserving all JSON bytes and newlines.

The extracted file is **218668 bytes**, SHA-256 `7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac`. It is **byte-for-byte identical** to the original released `compatibility/hia-compact/toolchain-lock.json`, Git blob `d8491ce7d990262f4425b27277602d56f01e1ea3`. Complete parsed-field equality is also verified. The independently computed hash equals the workflow's printed candidate-lock digest. This comparison uses actual generated output, not a reconstruction from the frozen lock.

All **53 actual printed source-input hashes** equal the original released map. Their sorted compact JSON digest is `7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`. All 53 source Git blobs were also independently compared with the exact a8dad tree. The canonical checker is restored to blob `21dc285a6edaff200e0207a59ad6c95a097646c6`; the separate typed checker does not change this compact closure.

The original main186 failure remains a failure. This new source and run demonstrate the repair without changing any release lock, compiler source, capacity, assertion or refusal requirement. The separate typed-buffer run 49359961646 has its own evidence and counts.

## Custody and scope

The full original log is **530613 UTF-8 bytes**, SHA-256 `2feb8c30474bf5a152b96d6b43c9c7db0bb3d800c134c96cf71e4f45c3542775`. Exact single-line observations, the generated lock, source map, source comparison, Actions metadata and manifest are retained here.

[Artifact 16795176552](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961685/artifacts/16795176552) is **25447037 bytes**, SHA-256 `8f8ec2bcbd9b6130dc255030649afabbc1600b43aa2567dd63f2322895dcdb1b`. API and original uploader identities match. This reviewer did not download or extract the ZIP; the candidate-lock bytes are directly retained in the original job log.

This is released ordinary compiler-profile qualification. It does not qualify a whole kernel, guest execution, privileged execution or full Linux compatibility. Historical calls and local runs are not added to this run's counts. Full Linux acceptance remains **HOLD**.

Only logs, JSON and Markdown are added. Evidence collection performs no compiler, native subject or guest execution and changes no source, workflow, lock or ref.
