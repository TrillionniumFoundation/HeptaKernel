# TLS retained-pair transfer v2: ordinary qualification

The seven new source files implement and test a separate retained-pair TLS
transaction state machine. The original zero-TLS task authorities, TLS owner,
compilers, gate and fixed stack policy are unchanged.

Actual native object: **1 object / 7 ABI records / 0 external calls**.
The unchanged gate has **24 object capacity** and **1,024 ABI record capacity**.
Native fixed-stack requirement is **36,256 / 65,536 bytes**.

Actual ordinary host batch: **1,858 subject calls**, **146 accepted data controls**,
**1,712 refused data controls**, **96 same-allocation calls**,
**1,120 full-owner word-drift controls**, **90 FAILED reentry refusals**.
Every saved full input/output/backing/guard record was reread. Fresh independent
saved verification passed 3 positive checks and 14 rejection controls, with no
additional subject invocation. Synthetic witness/receipt updates do not count as
hardware snapshots, MSR writes, protected origins or real task switches.

**Privileged host calls: 0. Actual task switches: 0. New guest boots: 0.
Whole Linux: HOLD. Default runtime: unchanged.**

The next integration will connect the unchanged typed snapshot/SET terminals,
protected retained task roots and actual CR3/CPL3 transport. Successful ordinary
data validation alone does not establish architectural authority.

## Complete deliverable

- [publication.json](publication.json): all source/evidence identities and actual job IDs.
- [native-report.json.gz](native-report.json.gz): full native qualification report.
- [host-report.json.gz](host-report.json.gz): full ordinary host qualification report.
- [calls.jsonl.gz](calls.jsonl.gz): every original subject call, full roots, guards and fixture injections.
- [independent-readback.json.gz](independent-readback.json.gz): saved verification and 14 rejection controls.
- [complete-native-capsule.tar.xz](complete-native-capsule.tar.xz): all 1,082 members, 29,334,388 original bytes.
- [capsule-manifest.json](capsule-manifest.json): every member's path, size, hash and original absolute path.
- [capsule-readback.json](capsule-readback.json): complete archive-member and original-file reread.

The capsule contains complete machine-code objects, linked and host shared ELFs,
native and host commands, source closure, independent model, all subject records,
the strict-qualified invoked compiler bytes and qualifying artifacts, and failed
development attempts kept distinct from successful runs. Failed authoring
attempts did not relax policy; the initial host fixture-generation failure
occurred before any subject call.

Base commit: 1b1ba0f2244d6df82d76d0d79fd7b4fa301468d5. Source changes: seven new files; no tracked old file changes.
See [the design and reproduction document](../../docs/native-tls-taskpair-transfer-v2.md).
