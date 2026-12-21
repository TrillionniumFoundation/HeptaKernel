# Typed retained-pair TLS restore v2: component qualification

The seven new source files connect the original typed snapshot/SET providers to
the frozen retained-pair transfer guards through one new HIA caller. The original zero-TLS task authorities, TLS owner,
compilers, gate and fixed stack policy are unchanged.

Actual native graph: **8 objects / 37 ABI records / 17 external calls**.
The unchanged gate has **24 object capacity** and **1,024 ABI record capacity**.
Native fixed-stack requirement is **49,168 / 65,536 bytes**.

Actual ordinary host batch: **332 subject calls**, **134 accepted data controls**,
**198 refused data controls**, **163 same-allocation calls**,
**99 controls ending FAILED with possible partial writes**, **67 FAILED reentry refusals**.
Every saved full input/output/backing/guard record was reread. Fresh independent
saved verification passed 3 positive checks and 14 rejection controls, with no
additional subject invocation. Synthetic witness/receipt updates do not count as
hardware snapshots, MSR writes, protected origins or real task switches.

**Privileged host calls: 0. Actual task switches: 0. New guest boots: 0.
Whole Linux: HOLD. Default runtime: unchanged.**

The native graph preserves the six original frame/owner/provider objects and
the published transfer object. The ordinary host graph contains four objects,
16 ABI records and seven calls, with explicit data-only snapshot/SET doubles.
Wrapper success leaves phase 6, awaiting protected CR3 installation and a separate
activation witness. The next increment adds protected task authority and actual
CR3/CPL3 transport. It is not included in this component qualification.

## Complete deliverable

- [publication.json](publication.json): all source/evidence identities and actual job IDs.
- [native-report.json.gz](native-report.json.gz): full native qualification report.
- [host-report.json.gz](host-report.json.gz): full ordinary host qualification report.
- [calls.jsonl.gz](calls.jsonl.gz): every original subject call, full roots, guards and fixture injections.
- [independent-readback.json.gz](independent-readback.json.gz): saved verification and 14 rejection controls.
- [complete-native-capsule.tar.xz](complete-native-capsule.tar.xz): all 3,465 members, 67,874,821 original bytes.
- [capsule-manifest.json](capsule-manifest.json): every member's path, size, hash and original absolute path.
- [capsule-readback.json](capsule-readback.json): complete archive-member and original-file reread.

The capsule contains complete machine-code objects, linked and host shared ELFs,
native and host commands, source closure, independent model, all subject records,
the strict-qualified invoked compiler bytes and qualifying artifacts, and the complete fresh prerequisite graphs. The original privileged provider
objects are preserved in the native graph and never loaded into the host process.

Base commit: 1b1ba0f2244d6df82d76d0d79fd7b4fa301468d5. Source changes: seven new files; no tracked old file changes.
See [the design and reproduction document](../../docs/native-tls-taskpair-restore-v2.md).
