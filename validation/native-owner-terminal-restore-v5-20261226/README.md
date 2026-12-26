# Native terminal restore-frame evidence, 2026-12-26

The first formal PC/Q35 v5 campaign passes: 2 fresh guest boots, 16 genuine
hardware IRQs and 2 new native terminal restore-frame handoffs. Each boot
also retains the original bootstrap restore; both calls use the unchanged
300-byte native HIA provider. Native public/private entries, the branch
before PUSHFQ and the final pivot block lead to the actual restored control
entry with all 15 GPRs, RSP, selectors and RFLAGS checked.

The terminal call reserves 512 bytes inside the permanent old task stack.
The complete 16,392-byte before-call allocation differs from the final
allocation only at eight exact native CALL/PUSH/store words. Both old CALL
return addresses remain allocated, together with every old task frame.
The final 28-byte native block sets RSP, pops 15 GPRs and executes IRETQ.
The instruction is bound through that complete block and the actual
restored destination; no separate IRET TB observation is claimed.
The independent terminal frame is unchanged in loaded memory. Existing
writable identity mappings do not provide a hardware read-only guarantee.

The earlier lifecycle remains qualified in full: 8 actual SIDT stores,
10 private IDTR admissions, 8 public f36 calls, 4 actual original f32 calls,
2 healthy route detachments, 2 wrong-callback refusals, 2 native source
quiesces, 2 wrong-count refusals, 6 integrated f30 calls, 2 healthy releases,
2 dirty quiet-admission refusals, 2 stale refusals and 18 quiet-body calls.
Two alias and two wrong-IDTR-limit calls refuse at their original native
boundaries. No v5 guest attempt failed or was discarded.

`receipt.json` is compact metadata. `retained-data.tar.gz.b64` is the actual
deterministic raw archive of 167 members, including all
88 files of the complete qualified campaign, five prerequisite
native build directories, the QEMU qualification report, reader and prior
native-control sources, and the separate development image build. It
includes CPU/interrupt traces, QMP wire and decoded journals, complete
physical dumps, CPU/PIC observations, objects, source copies and commands.
The actual 14 new reader/source controls passed. The unchanged v4 native
prerequisite's 18 controls had passed independently. Those test observations
are explicit metadata, not invented raw test logs.

An independent fresh-process saved replay passes and adds zero executions.
The development image build is compile-only. Its early builder observation
field was clarified before the formal campaign; its historical binding is
not promoted to saved replay or current qualification. The final formal
image carries its own frozen source identities and actual runtime evidence.

```sh
python3 validation/native-owner-terminal-restore-v5-20261226/verify_archive.py
python3 validation/native-owner-terminal-restore-v5-20261226/verify_archive.py --extract /absolute/new-retained-directory
```

Archive integrity checks add zero guest executions. The full signed-package
QEMU capsule and compiler environment are not bundled. Original absolute
roles remain recorded; extraction elsewhere is not automatic requalification.
The small failure file is metadata, separate from retained raw data. Earlier
v1/v2/v3/v4 publications remain unchanged.

Report SHA-256: `428ba94ff72f1723ba2e9518b6f449f337963a12073a612ec0c885f9b8b60390`.
Image SHA-256: `0887525abb0fe01dc78a90ef0aa2ac1b4426996e2685d9eea55438a6bf57fa57`.
Clock: `-icount shift=3,align=off,sleep=off`.

This closes the bounded native cross-allocation control-flow handoff. Old
stack storage remains permanently allocated. SMP, reclamation, production
adoption and full Linux acceptance remain HOLD.
