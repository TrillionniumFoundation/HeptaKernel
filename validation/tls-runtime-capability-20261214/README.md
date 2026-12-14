# TLS runtime capability: fixed compiler source audit

**The frozen kernel-tlb compiler has raw MSR access, but it does not expose the FS/GS selector operations or a composable safe GS-update helper needed for complete Linux TLS application.** This is a static capability audit, not a native test result.

## Exact source boundary

HeptaKernel is pinned to [85ac2f1f1f79789b23b629928f723978148d30f8](https://github.com/TrillionniumFoundation/HeptaKernel/commit/85ac2f1f1f79789b23b629928f723978148d30f8). Its unchanged kernel lock identifies Hepta [565ee9bb13c06e6aaf748611747617379b76c4c2](https://github.com/TrillionniumFoundation/Hepta/commit/565ee9bb13c06e6aaf748611747617379b76c4c2) and compiler SHA256 `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`. The complete-file Git blobs, UTF-8 byte counts and SHA256 hashes for18 inspected files are in `audit.json`.

The absence findings use the public keyword registration in [qualify_hia_kernel_selfhost_invlpg.py](https://github.com/TrillionniumFoundation/Hepta/blob/565ee9bb13c06e6aaf748611747617379b76c4c2/tools/qualify_hia_kernel_selfhost_invlpg.py), its seven imported operation modules, and the base generator. They concern this exact frozen profile, not every possible backend.

## Available and missing capabilities

| Capability | Source-backed status |
| --- | --- |
| Raw MSR read/write | Available: read takes a u32 index and returns u64; write takes u32/u64. Effects are privilege/trap. |
| FS/GS selector read/load | No public operation in the audited registration. |
| RDFSBASE, RDGSBASE, WRFSBASE, WRGSBASE | No public operation in that registration. |
| General SWAPGS or safe GS selector/base update | No composable operation in kernel-tlb. A separate syscall terminal embeds entry/return SWAPGS. |
| Existing disk-init GS installer | Boot-only installation after checking IF clear and both prior GS-base MSRs zero. |

The [MSR extension](https://github.com/TrillionniumFoundation/Hepta/blob/565ee9bb13c06e6aaf748611747617379b76c4c2/tools/hia_kernel_selfhost_msr.py) supplies typed register access. It does not grant authority over arbitrary register indices or establish selector, task, ownership and Linux completion semantics.

The selector helpers in `tools/hia_kernel_rf_overlay.py` and `tools/hia_user_frame_overlay.py` check fixed CS/SS values inside existing terminal lowering. Their name does not imply FS/GS read/load support.

`tools/hia_syscall_capture_overlay.py` belongs to the separately locked syscall.v1 profile. Its complete `x86.syscall.dispatch_user` terminal changes to trusted kernel GS before the first memory access and changes back for user return. This is not a call-return helper that arbitrary HIA code can use to clear a user GS selector. The overlay's complete hash was checked against its own frozen lock during this audit.

`src/disk_init_syscall_gs.hepta` verifies a descriptor, callback and stack, checks IF clear, requires both GS-base MSRs initially zero, then installs the trusted descriptor into IA32_KERNEL_GS_BASE. Its preconditions make it boot setup, not an implementation of running-process ARCH_SET_GS.

## Next runtime requirements

A complete TLS path still requires an authoritative selector/base snapshot and an owned application terminal that handles selector clearing. Inside the syscall callback, active GS belongs to the trusted kernel descriptor; user GS is inactive. Application must preserve that trusted state rather than treating any raw MSR write as the complete Linux operation.

Task identity, exclusivity and freshness must hold through commit. GET additionally needs owned eight-byte copyout and a result determined by actual completion. The default syscall158 route and architectural-return integration remain separate from the ordinary plan and validator.

These are actual missing contracts. The static availability of MSR read/write does not close them. Any new compiler or terminal capability requires its own source-bound qualification; this audit does not propose changing the existing locks or capacities.

No repository code, native instructions, privileged operations or guest were executed to produce this evidence. Only JSON/Markdown files were added. Runtime qualification remains false and full Linux acceptance remains HOLD.
