# TLS103 corrected physical-binding run: retained failure

The first complete run of source `ccd1f59a7864e7f80e89b9e784a85ef135fcb3cf` failed. This record preserves the original GitHub API responses and complete decoded job log; it does not start another run.

- Run: [49451344882](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49451344882), job `152225328460`.
- Job: 2026-12-15 02:59:45–03:57:14 UTC.
- Steps 1–17 succeeded. Step 18 ran from 03:05:41 to 03:56:07 and failed. Steps 19 and 20 were skipped. Artifact upload succeeded.
- The complete original log is 207,792 UTF-8 bytes, SHA256 `19f2e9e6ec4f015580efa34aa982e460ebcda75d8df6797868e1987e4513b15a`. The leading UTF-8 BOM is retained.
- Artifact `16842012836` is 304,743,047 bytes, SHA256 `54f6007c75c468aaad11bfb9855745517ee82eab8b34f8abd4914262893e4e99`. The API and original upload log agree. The archive was not downloaded or unpacked by this reviewer.

## Exact first failure

The exception is `check_disk_init_boot_stack.ProofError: context constructor request or callback/stack target changed`. The trace reaches `check_disk_init_tls_owner_syscall_stack.py:245`, then `disk_init_tls_dispatch_binding.py:223`, then the old `check_disk_init_syscall_exit_stack.bind_physical` request comparison.

The first repair strictly versioned the direct physical-binding call in the 103 proof. The same proof later calls the shared `wiring.physical_views`, which still invokes the legacy binder. This second path compares the entire 80-byte constructor request using the original timer callback, whereas the 103 image contains the separately versioned TLS IRQ adapter. The source identities and full traceback are retained beside this explanation.

No old layout check should be deleted, weakened or supplied with altered symbols to make the image pass. A successor must preserve the complete old physical-root and callback constraints and explicitly bind the versioned request on every 103 path. This record makes no claim that such a successor has already run or passed.

## Scope

This is a failed static qualification, not a timeout or a measured stack overrun. Success of earlier compiler stages does not imply that the 103 full image, four stacks, final producer reread or final artifact/source reread passed. No normal TLS guest is authorized by this result. The prior `c73812f4` failure remains separate in `b38bd444d4d1e668b590fe23e6e22c53718a1c3b`; neither failure is overwritten by component progress.

Only read-only API retrieval, text/hash analysis and this evidence commit were performed by the reviewer. No repository code, compiler, native subject or guest was executed, no workflow was retried or cancelled, and no ref, old checker, lock or budget was changed.
