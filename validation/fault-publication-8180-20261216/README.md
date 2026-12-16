# Native HIA fault publication: focused CI evidence

The focused fault-publication workflow passed on source commit
[`ad47c3bcc2ff4bbdf3eb3738e4c45e9dce91596f`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ad47c3bcc2ff4bbdf3eb3738e4c45e9dce91596f)
in [run 49728668465](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49728668465),
[job 153189258281](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49728668465/job/153189258281)
on 2026-12-16. The job built a fresh 88-object image, retained all 87 predecessor
objects and bound all nine requested campaign reports to that image.

This receipt qualifies the focused native fault-publication integration under
its existing bounded runtime assumptions. It retains
`complete_runtime_matrix_qualified=false`, `full_hia_rewrite_complete=false`
and `full_linux_acceptance=HOLD`.

## Observed campaigns

| Campaign | Observed result |
| --- | --- |
| Original fault-publication component | 446 unmodified calls and 32 compiled normal-return controls; 478 total calls |
| Copied production transport | 216 ordinary transport calls and 15 shape refusals; 231 normal host returns |
| Runtime transport/object/metadata binding | 37 static rejection controls; no changed image executed |
| First-entry fault-stack proof | 40 static rejection controls |
| Bounded CPL3 stop paths | 4 guest executions and 4 native stop-report calls |
| RO/NONE hardware protection faults | 4 guest executions, 8 completed syscall returns and 4 delivered page faults |
| Normal disk runtime | 12 boots and 308 actual syscalls |
| Terminal process campaign | 6 boots, 150 actual syscalls and 144 completed returns |
| Readonly disk runtime | 12 boots and 308 actual syscalls |

The aggregate receipt records **38 guest executions, 774 actual syscalls and
8 actual guest fault entries**. Privileged host calls and altered-image
executions remain zero. Host calls, static controls and guest executions are
separate inventories.

## Exact image and stack bounds

The ELF32 boot image contains 2,432,664 bytes and has SHA-256
`d3a53829a4c3b00a2afed7db8e13185fe55cdb5701ac37f2ee9dea9b12467739`.
Its build report contains 28,794,007 bytes, binds 418 source inputs and has
SHA-256 `21f72747bde1417a58efca02a0c712a0f18be3d19e805ea33f66226e773a1a4e`.

The observed capture kind is `hia-fault-publish-v1`. The native publisher's
transitive bound is 2,216 bytes; its publication path peaks at 2,432 bytes.
The existing fatal-stop path still determines the 2,784-byte overall maximum.
The unchanged three-times-maximum plus 4,096-byte reserve policy requires
12,448 bytes within the 16,384-byte fault stack. The separately proved boot
stack requires 65,056 bytes within its unchanged 65,536-byte reservation.

The qualified QEMU binary SHA-256 is
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
All five guest campaign report identities, the exact compiler/component
receipt, transport and binding reports, stack proof and controls are retained
in the printed CI receipt.

## Evidence and artifact provenance

- `job-153189258281.log` is the decoded job log retrieved through GitHub.
  Its SHA-256 is `2c11e6f4ef50a91a38ab5d3c9e549edfb71240fcdbc7522822625250e94b8bfd`.
- `ci-receipt.json` is the final JSON receipt extracted from that log and
  formatted for review. It retains the original source commit, workflow run,
  target inventory and report/image identities.
- `jobs.json` retains the successful job and step results from the GitHub API.
- `artifacts.json` retains the artifact metadata returned for the same run.

| GitHub artifact | ID | Reported bytes | GitHub-supplied SHA-256 digest |
| --- | ---: | ---: | --- |
| Native fault-publication evidence | 16968840396 | 399,504,321 | `ce95143aeab6e29d6795619d650f3bd26f062153dfb90b8aae873859fadc9dbe` |
| Qualified QEMU package | 16966563039 | 24,526,376 | `f23014e0e2f3dc528a4a80a97d3f282b44c936f6beb1371b5734656c69580f1e` |

Artifact sizes and digests above are GitHub metadata. The local evidence
retained here is the decoded log, its printed receipt and the API metadata;
no local artifact ZIP readback is claimed.

This evidence update changes no production code, compiler, acceptance gate or
test. The first-entry fault-stack scope does not extend to fault recovery,
nested exceptions, SMP or full Linux compatibility.
