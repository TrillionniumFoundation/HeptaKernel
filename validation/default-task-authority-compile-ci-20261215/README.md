# Default-frame task authority: real compile-only CI

Source: 3d70dfd59ad4ea0de20dc4e98c65f26bd525a01a.
Run 49445192540 / job 152204420191 succeeded on 2026-12-15. The exact
same-HEAD receipt is **COMPILED**, not behavior or runtime qualification.

All five original released producers passed. Each of the three subject objects
compiled twice with empty PATH and identical bytes. The original cap24 gate
accepted three sealed objects, sixteen ABI records and four external relocations.
All twelve exports, both complete original provider objects and their five
exports remain. Ordered metadata is exactly 5,216 bytes.

The subject library was statically linked and inspected, never CDLL-loaded or
called. It is 141,872 bytes, SHA256
fbbf042ad09d0b99fa598c384118b6bab308b412cb0af89f28391fe845c56ac8.
The original producers and native gate retain their own loaders. No whole-job
zero-CDLL claim is made.

## Actual standalone bounds

Every row uses the complete final linked graph. The unchanged formula is
3*(P+8)+4096 <= 65536, including the eight-byte outer CALL return slot.

| Export | Transitive P | Required bytes |
|---|---:|---:|
| native_default_task_capture | 12360 | 41200 |
| native_default_task_cleanup_finish | 12568 | 41824 |
| native_default_task_dispatch | 16584 | 53872 |
| native_default_task_init | 8904 | 30832 |
| native_default_task_legacy_finish | 12184 | 40672 |
| native_default_task_selected_frame | 11960 | 40000 |
| native_default_task_wake | 14280 | 46960 |
| native_task_normal_terminal_publish | 7704 | 27232 |
| native_task_wait4_plan | 8648 | 30064 |
| native_task_wait_consume | 9544 | 32752 |
| native_task_wait_plan | 7384 | 26272 |
| native_task_wait_plan_validate | 8088 | 28384 |

Maximum dispatch P=16,584, outer-call total=16,592, required=53,872; the fixed
65,536-byte reservation retains 11,664 bytes. All twelve formulae were
independently recomputed while capturing evidence, with no subject execution.

CI reread 177 component inputs, eight CI inputs and 3,074 output files totalling
85,263,278 bytes. This capture separately retrieved and hashed the six authored
files in source-identities.json; it does not call those six reads an independent
replay of all CI input files.

## Original records and artifact boundary

job.log is the complete API log: 208,629 UTF-8 bytes, SHA256
2962c82a63cad35a1bdd5b8c5367a49dbb74480a875bcda2789b52193075ab70.
printed-ci-receipt.json is exactly log line 1901 after the timestamp prefix,
without an added newline: 20,140 bytes, SHA256
935f9725cfba0112e879a2e516db4e4e136ab58f2b7208d6062f5090833787aa.
Markers are lines 1900 and 1902. Reformatted JSON is not substituted for it.

The successful job uploaded artifact 16835353028, a 15,723,145-byte ZIP with
SHA256 904181df105d2f232f229d06420a103cdf7a7495044dc90ca74575ccb0d5be1b.
It includes the full producer/component directories, original stdout/stderr,
objects, source snapshots, gate packets and readback inventories. Its complete
API metadata is preserved here; this Git evidence commit does not contain or
claim to have downloaded the ZIP payload. Reported expiry is 2026-12-22.

New subject entries, original wait-provider entries, privileged subject entries,
guests, deliberate fault/protection probes and execution of modified subject
machine code are all zero. Evidence capture added no compiler, subject or guest
invocation.

Full four-stack image proofs and hardware provenance for current task,
continuations, CR3/TSS/GS/TLS remain pending. Default wait4, actual exit cleanup,
blocking wake, fork, slot reuse and reclamation are not qualified. Full Linux
acceptance remains HOLD.

[Original run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49445192540)
