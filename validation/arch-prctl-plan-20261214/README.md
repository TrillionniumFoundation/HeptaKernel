# Ordinary FS/GS planner: observed CI qualification

The exact source [a4f9ea36a1db58ed3b6886fc075da3bf2b9915e8](https://github.com/TrillionniumFoundation/HeptaKernel/commit/a4f9ea36a1db58ed3b6886fc075da3bf2b9915e8) completed its standalone ordinary host campaign and final receipt successfully. [Run 49307184327](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49307184327), [job 151714684963](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49307184327/job/151714684963), ran from 2026-12-14T14:21:09Z to 2026-12-14T14:23:10Z.

## Observed results

| Observation | Result |
| --- | ---: |
| Ordinary native calls | 2780 |
| Planner / read-only validator calls | 558 / 2222 |
| Freshness data controls, included above | 1664 |
| Original native graph | 1 object / 2 records / 0 relocations |
| Unchanged object capacity | 24 |
| Required standalone stack / capacity | 26608 / 65536 bytes |
| Tracked host source blobs reread by CI | 179 |
| Host artifact files reread by CI | 183 |
| Additional native calls during independent replay | 0 |
| Actual arch_prctl / hardware / user-pointer accesses | 0 / 0 / 0 |
| Privileged host / guest executions | 0 / 0 |

The final receipt records PASS, an empty root git status, complete source/tool/object and loaded-text readback, and binding of host/native reports and stack measurements. The two export bounds are 7464 and 7496 bytes before the unchanged call-return and threefold-plus4096 reserve calculation. This standalone result does not prove the integrated syscall stack.

The ordinary campaign used allocated private buffers. Its1664 single-bit freshness data controls are already part of2780 calls, not additional calls. Independent replay rechecked the complete inventory and attempt/return journal, including711740 payload bytes and1067520 guard bytes across observations, without executing the component again.

Released Core, kernel, views, subviews and disjoint compiler reproduction, HIA/reference recomposition, build, host, final recorder and artifact upload all succeeded. These separate stages do not add planner/validator execution credit.

## Exact retained identities

- Complete original job log: **154083 bytes**, SHA256 **d0af3c044439efb8fed557f3b3bc1667c7bec1a8a2b0d61d119998601fc3380d**.
- Host report named by the receipt: **47310 bytes**, SHA256 **7942b413fea21941e049c23bf6f54c7358cda0bdec83080b7243ba8644f1866e**.
- Native report: **61135 bytes**, SHA256 **37b250345d66a435a65eb73d4c166a4c5928ed21d8c97b6c0dd784d090d9b1dc**.
- HIA source: **22137 bytes**, SHA256 **bb76c87937f7f7d1238c7ffadae50fa614c6f6cfc0c782f746614cb85d882b62**.
- [Artifact 16761214037](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49307184327/artifacts/16761214037): **16169472 bytes**, **sha256:dd114696997ee7419ff0d38930f116c76f09ab245af108e360974f8e92851864**. API expiry: 2026-12-21T14:23:02Z.

The uploader log and artifact API agree on ID, size and digest. This capture did not download or independently hash the complete ZIP. Those are reported archive identities, not an additional archive readback claim.

`ci-receipt.json` preserves the original JSON payload from log line1601 with one newline; artifact-file formatting is not inferred. `checkout-status-log.json` likewise preserves the printed status payload, not the byte-identical563-byte artifact file named by the receipt. That status records zero dirty entries and exact expected/actual Core `f33d8da316de8fdf27b504371f1a5310997ff548` and kernel `565ee9bb13c06e6aaf748611747617379b76c4c2` commits.

Eight named source/document files were independently fetched and hashed at this exact commit. The broader179-source/183-artifact verification is an observed CI check, not a claim that this capture independently downloaded those files. The17 parseable single-line JSON payloads are retained with original strings, timestamps and line numbers; all other output remains in the complete log.

## Earlier failure and repair

Source43357afedd1016b2a65ea738b593c486a888f13c passed its2780-call host step but failed the final strict empty-git-status assertion in run49301136291/job151693440411. Its actual dirty entries were not printed and remain unknown. [Failure evidence](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8d793bcf9fa38f94c1c8cc5178e5de0ef5f12ee9) remains a failure.

The successful source changes only the workflow and recorder. The two pinned external checkouts moved from `.upstream` to the already ignored `.toolchain`; the strict empty-status assertion remains. The recorder now prints exact status/pin diagnostics and binds source/report/artifact inventories. Production HIA, ABI, builder and host test are unchanged. After normalizing the checkout-directory spelling, the workflow is byte-identical to its predecessor. The new PASS does not retroactively change the earlier conclusion or establish its unprinted dirty-path list.

## Qualification boundary

This is an ordinary private-data planner and freshness validator. Hardware snapshot acquisition/application, selector handling, owned GET copyout, task locking/identity, default syscall158 dispatch and architectural return remain separate. Numeric GET destinations were not dereferenced and no hardware FS/GS state was installed.

The receipt retains `hardware_apply_qualified=false`, `get_copyout_qualified=false`, `runtime_qualified=false`, and `full_linux_acceptance=HOLD`. No default-runtime or full-Linux credit is added. Preparing this evidence executed no repository code, added no native/guest calls and moved no refs.
