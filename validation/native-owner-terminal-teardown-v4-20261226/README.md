# Native terminal IDTR admission evidence, 2026-12-26

The completed PC/Q35 v4 campaign passes: 2 fresh guest boots and 16 genuine
hardware IRQs. The public f36 route entry executes 8 times; its private f37
IDTR admission executes 10 times and issues 8 actual native SIDT stores.
Two scratch-alias calls refuse before SIDT or detachment. Two calls observe
an intentionally loaded IDTR limit of 4094 and refuse before detachment.
Two wrong-callback calls pass IDTR admission but preserve all 256 routes.
Two healthy calls pass native IDTR admission before and after detachment.
The full 64-bit base, 16-bit limit, scratch geometry, guards and six-byte
descriptor tail are bound in native code and actual guest evidence.

All earlier qualified operations remain: 2 native source quiesces,
2 wrong-count refusals, 6 integrated f30 calls, 2 healthy lease releases,
2 dirty quiet-admission refusals and 2 stale refusals. The complete trace
contains 18 quiet-body calls. A fresh-process saved replay passes and adds
no guest executions. No v4 guest attempt failed or was discarded.

`receipt.json` contains compact metadata. `retained-data.tar.gz.b64` holds
178 raw archive members, including all 87 files of
the complete qualified campaign, five native prerequisite build directories,
the QEMU qualification report, control sources and the separate development
probes. Complete CPU/interrupt traces, QMP wire and decoded journals,
CPU/PIC snapshots, physical dumps, source copies, objects and commands are
retained. The 18 native and 16 reader controls passed; their results are
metadata recorded from actual tool outputs. A separate raw native-control
stderr file was not retained and is not invented in this archive.

The development SIDT-store, six-argument wrapper and image-build probes are
compile-only. The observer probe is assembly-only. They receive zero guest
or native execution credit. The early image build captured a reader while
it was being developed: its historical reader identity is not promoted to
current source qualification or replay. The final formal image has its own
complete frozen-source binding and actual two-machine qualification.

```sh
python3 validation/native-owner-terminal-teardown-v4-20261226/verify_archive.py
python3 validation/native-owner-terminal-teardown-v4-20261226/verify_archive.py --extract /absolute/new-retained-directory
```

Archive verification adds no execution credit. System compilers and the full
signed-package QEMU capsule are not bundled. Original absolute path roles
remain unchanged; extraction elsewhere is not automatic requalification.
`failed-attempts.json` is metadata and original paths, separate from the raw
retained files. Prior v1/v2/v3 publications remain unchanged.

Report SHA-256: `fc0da133d87d13eb7ada0649ab29620dbdb57c7b2d009e755f93f8005afe648c`.
Image SHA-256: `329e4e05e031c69d178253cabc3e5c1487aed689c818cd78d5e2814c7143a7e3`.
Clock: `-icount shift=3,align=off,sleep=off`.

The loaded IDTR is now admitted by native HIA. The control-stack pivot
remains an explicit assembly caller premise. Scope is one BSP and permanent
task storage: no physical reclamation, reuse, SMP or production-default
change is claimed. Full Linux acceptance remains HOLD.
