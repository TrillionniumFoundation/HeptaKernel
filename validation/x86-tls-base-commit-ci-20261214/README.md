# TLS base-commit: observed normal CI qualification

**Observed PASS** belongs to source [d2281232bcd427cca7c01a6c6f9db51ec60bc691](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d2281232bcd427cca7c01a6c6f9db51ec60bc691), [run 49383855329](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49383855329) and [job 151989477441](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49383855329/job/151989477441). The job ran from 20:33:34 to 20:34:26 UTC on 2026-12-14. The full original API log is retained; the complete receipt appears between `TLS_BASE_COMMIT_NORMAL_CI_RECEIPT_BEGIN` and `TLS_BASE_COMMIT_NORMAL_CI_RECEIPT_END`.

## What actually ran

The fixed, previously qualified kernel-buffer compiler was recovered by rereading its durable archive. No archived subject was executed and the historical 745-call compiler qualification was not rerun or added to this campaign. The original component was compiled twice with empty PATH, then run in the normal PC and Q35 fixtures. Receipt construction added no native compiler invocation, subject entry or guest boot.

| Actual outcome | Count |
| --- | ---: |
| Original subject entries across two guest boots | 256 |
| Applied observations | 64 |
| Normal precommit refusals | 192 |
| Shape refusals | 80 |
| Stale complete expected tuple refusals | 64 |
| Option / base-range / nonzero selected-selector refusals | 16 each |
| Repeated applied calls on the same allocation | 32 |
| Refusals preserving an old APPLIED receipt | 192 |
| Nonzero returns authorized by the comparison oracle | 0 |
| Applied calls with nonzero unselected selector | 32 |
| SET_FS / SET_GS applied observations | 32 each |
| Applied selected-base changes / unchanged values | 28 / 36 |
| Complete backing bytes / guard bytes compared | 114,688 / 65,536 |
| Before/after hardware states | 512 |
| Host subject calls / host privileged subject calls | 0 / 0 |

The short normal-stage JSON and the final receipt repeat the same 256 entries. They are **not two campaigns**. The local proof already present in parent d228 is a separate execution; its calls are not added here. Source-admitted WRMSR paths are recorded separately from direct instruction tracing, which this campaign does not perform.

## Native identity and fixed stacks

The unchanged original object is 10,568 bytes with SHA-256 `271e8cb8132d2d8c64965b6da8f6bac456d155c36a1e843bb27c217fe3536cab`. Its complete text is 9,457 bytes, SHA-256 `f9ce9e519b216af325e215940bb02d0b70fd764b02272e30e79a4b20e5a1234d`. This is one object, one contract7 record, zero imports and zero external relocations. Complete original text and metadata are bound in the normal images.

The standalone requirement is **19,264 bytes** and the normal complete call path requires **19,408 bytes**. Both retain the 65,536-byte configured stack, multiplier3 and reserve4,096. This evidence does not introduce a different budget or claim an ordinary native prelink gate for contract7.

## Evidence custody

The final CI recorder reports **37 current source inputs** and **103 artifact files** reread: producer7, native39, normal53 and environment4. The complete receipt retains those inventories and source snapshots. This evidence task independently matched all37 recorded source Git blobs, file types and sizes to the exact d228 tree, and checked original/saved source hashes and sizes agree. It performed no native or guest execution.

The complete original job log is **205,031 bytes**, SHA-256 `86311b44238ef65afd82ff7cff20115da48c588263f5b6df2129c3bee366a08c`. The four printed JSON observations are retained separately with exact log-line attribution. The receipt file contains the exact complete JSON text from the log plus a terminating newline; it is not presented as an independently extracted artifact file.

[Artifact 16805103907](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49383855329/artifacts/16805103907) is **1,516,041 bytes**, SHA-256 `a0ca83ccb105d330890253517d4fec409b2f87bc0bbd94a8006f32a9af4ecfb2`. Its API identity and successful upload log agree. The connector materialized a download reference, but this evidence task did not independently hash the ZIP or extract its members. The original normal report identity in the receipt is 514,093 bytes, SHA-256 `d7ef6f1c26eaacd9eb78b99c0365926eefee6b3b76e39fac48115b8ac510d17b`.

## Qualification boundary

This PASS covers the declared normal, single-BSP, zero-selected-selector subset in the two fixed QEMU boards. It does not qualify selector clearing, actual syscall158, task identity or epoch, a trusted kernel consumer of the receipt, cached thread state, production migration/NMI exclusion, interrupt delivery, nested entry, postwrite mismatch, rollback, atomic receipt publication or GET copyout. The old APPLIED refusal cases validate the explicit comparison oracle; they do not establish production authorization.

No deliberate fault, protected-page probe, invalid-memory probe or modified-instruction execution was introduced. Runtime qualification is **false**, default syscall158 integration is **false**, and full Linux acceptance remains **HOLD**. All source, tests and workflows remain unchanged by this evidence commit.
