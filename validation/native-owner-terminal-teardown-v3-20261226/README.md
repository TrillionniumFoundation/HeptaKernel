# Native terminal teardown evidence, 2026-12-26

The completed PC/Q35 v3 campaign passes: 2 fresh guest boots, 16 genuine
hardware IRQs, 2 native source quiesces, 2 wrong-count source refusals,
2 native route detachments and 2 wrong-callback route refusals. The retained
v2 release chain also passes: 6 integrated f30 calls, 2 healthy releases,
2 dirty quiet-admission refusals and 2 stale refusals. There are 18 actual
native quiet-body calls across both boots, including 8 inside native detach.
A fresh-process saved replay passes and adds no guest executions.

The final IRQ's source quiet operation leaves only ISR81 set until the
original native EOI. Actual IRET reaches task0, which performs the unchanged
nonreturning control-stack pivot. Native detachment refuses the wrong old
callback without a state change, then redirects all 256 complete gates and
the dispatch cell. Every detachment CPU boundary binds the loaded IDTR as
an explicit caller premise. No physical reclamation or storage reuse occurs.

`receipt.json` is compact metadata. `retained-data.tar.gz.b64` contains the
actual deterministic gzip/tar archive: 124 raw members, including
all 84 files of the complete qualified output, four native
prerequisite build directories, the QEMU qualification report, and control
sources plus the actual native-control log. Complete
raw CPU/interrupt traces, QMP wire and decoded journals, CPU/PIC snapshots,
physical dumps, source copies, objects and command logs are retained.

```sh
python3 validation/native-owner-terminal-teardown-v3-20261226/verify_archive.py
python3 validation/native-owner-terminal-teardown-v3-20261226/verify_archive.py --extract /absolute/new-retained-directory
```

Archive verification adds no execution credit. System compilers and the full
signed-package QEMU capsule are not bundled. Original absolute path roles
remain unchanged; extraction elsewhere is not automatic requalification.
`failed-attempts.json` is explicit metadata, not a raw archive of failed runs.
Earlier v1 and v2 evidence remains in its separate published directories.

Report SHA-256: `08548963797a55f6fe76d30472580587dba7a6d41cc72aae8d8a2e94d75accb2`.
Image SHA-256: `9bace3d2e4d9c63040c12df2a07c11abd056f5a9646fc4880fa553fd52555854`.
Clock: `-icount shift=3,align=off,sleep=off`.

Scope is one BSP, permanent task storage and a caller-owned stack pivot.
SMP, reclamation, production adoption and full Linux acceptance remain HOLD.
