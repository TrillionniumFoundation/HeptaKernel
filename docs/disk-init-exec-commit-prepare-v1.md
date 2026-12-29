# Private preparation for bounded executable publication

This ordinary HIA owner prepares one transaction containing six future user
pages, descriptor closure, the next executable pin, a complete new raw160
return frame and exact NONBLOCK begin/end effects. It leaves the actual raw
frame and all 122880 bytes of the actual runtime context unchanged.

It is the preparation half of a future hardware publication boundary.
This component performs no physical write, CR3 operation or user transition.
The default 101 and 102 runtime graphs and their syscall dispatch remain
unchanged. Actual argv/envp ownership capture and pathname selection are
separate caller obligations. Full Linux acceptance remains HOLD.

## ABI and storage

The sole export is:

    native_disk_init_exec_commit_prepare_v1(
        raw: readbuf160, context: readbuf122880, packet: mutbuf390704
    ) -> u64

The three descriptors occupy six machine argument words. The packet must
have exclusive storage disjoint from both read-only roots. The retained
ordinary profile enforces static sibling interval proofs inside this owner;
arbitrary external descriptor aliasing remains a caller precondition.

The input is the combined 13184-byte request at packet offset 256. Its first
48 bytes contain version, full syscall 59, expected executable epoch, candidate
inode and epoch, and reserved zero. Its canonical snapshot is replaced from
actual context offset 70112 before planning. Its argv/envp pointers and private
4096-byte capture window keep the existing combined-plan ABI. Pointers must
refer to that captured window at 0x600000, not arbitrary actual process memory.

| Packet range | Bytes | Meaning |
| --- | ---: | --- |
| 0 | 256 | Completion header and full-width provider diagnostics |
| 256 | 13184 | Caller request, refreshed canonical snapshot and captured vectors |
| 13440 | 65440 | Retained combined FD, ELF and stack plan |
| 78880 | 65440 | Complete independent native recomputation |
| 144320 | 122880 | Exact before-context snapshot |
| 267200 | 122880 | Private after-context |
| 390080 | 160 | Exact before-frame snapshot |
| 390240 | 160 | Private replacement raw frame |
| 390400 | 160 | Exact prepared armed NONBLOCK sidecar |
| 390560 | 16 | Frame constructor request |
| 390576 | 128 | Frame constructor state |

The prepared five ELF pages are packet[49536:70016]. The new stack page is
packet[74784:78880]. They remain private bytes. The terminal must separately
admit six actual physical frames and every buffer/table exclusion before
using these ranges.

## Ordering and failure behavior

After exact shape checks the owner clears the header and private work ranges
while preserving the caller input, then snapshots both actual roots.
It classifies the syscall using raw RAX & 0xffffffff == 59, matching the
existing frame/capture contract. The complete original RAX and every other
raw byte remain unchanged in the before-frame snapshot. The private request
still carries the normalized full-width number 59. It also requires CS 67,
SS 59, a fixed user code RIP, fixed user stack RSP, and a zero process
sidecar. The RSP may equal the top of the stack.

The unchanged NONBLOCK begin runs on private frame/context siblings.
Its exact resulting 160-byte sidecar is retained. Then the unchanged combined
plan prepares FD closure, five ELF pages and the startup stack; its validator
recomputes and compares the entire 65440-byte result. The canonical plan is
copied into the private context, and its executable epoch advances exactly
once while the active candidate inode and inode epoch replace the old pin.

The complete original frame-constructor body produces a new frame with zero
general registers, R11/RFLAGS 514, RCX/RIP equal to the admitted entry,
the planned RSP and user selectors 67/59. Only its profile header and explicit
ordinary export declaration differ from the original source. The unchanged
NONBLOCK end then runs on this private new frame and context.

Before READY the owner independently checks the complete input/plan/recompute
bindings, the new canonical state and pin, all 20 frame words, both NONBLOCK
sidecars, and every context word outside the intended modifications. Context
changes are confined to FD/OFD[70112:70880], pin[79112:79136] and persistent
NONBLOCK flags[119040:119104]. The final transaction words are zero, including
the active flag. A flag survives exactly when the corresponding OFD was live
before and remains live afterward; final release clears it.

Header words at offsets 96, 104, 112, 120 and 128 retain begin, plan,
validation, frame and end statuses. All u64 statuses stay full-width.
The frame provider's u32 is zero-extended. Any nonzero frame status is EIO.
Stage at 152 is: 1 snapshots, 2 begin, 3 plan, 4 validation, 5 frame,
6 end, 7 complete. READY (0x3130504358454b48) is written last.

Every shape-valid failure leaves READY zero and preserves both actual roots.
Private work can contain a completed FD/image plan, armed sidecar or replacement
pin even when the later vector/frame check refuses; none is live publication.
Wrong root sizes preserve all three roots, including a previously READY packet.
A caller must require the returned status to be zero before consuming a packet.

## Native qualification and controls

The strict graph contains twelve whole ordinary objects, 30 ABI records and
17 native call relocations. It includes the exact retained nine-object joint
graph, this packet owner, the complete unchanged NONBLOCK owner, and the
header-adapted complete frame constructor. The original 24-object native gate,
compiler identities and stack policy stay unchanged. No privileged import
is created or renamed.

The native campaign compares every byte of all three roots and all guards.
It covers descriptor alias patterns and CLOEXEC masks, both executable inodes,
old pin choices, large epochs, surviving/released NONBLOCK flags, full register
replacement, invalid raw/process/sidecar/request state, stale epochs, ETXTBSY,
vector failure after private FD planning, wrong root sizes, and same-allocation
success/refusal/recovery.

Four separately compiled provider outcomes retain a high 32-bit failure from
begin, joint planning and end, and a normal-return malformed frame. Two
separately compiled bad callers publish after plan refusal or publish the PHDR
as header RSP. They return normally and must be detected by complete byte
comparison. Saved replay reads the original captures, validates whole compiler
outputs and native links, and performs zero additional native calls.

This is standalone component stack evidence. The actual syscall callback stack,
physical page ownership, TLB sequencing and CPL3 image transition require
separate hardware-terminal qualification. The prepared begin/final sidecars
allow a terminal to cover live FD/pin/frame publication with an active interval,
but this ordinary owner alone does not establish that ordering in live memory.

## Reproduction

Use the already qualified combined-plan report and unchanged toolchain paths:

    python3 -I -S -B tests/disk_init_exec_commit_prepare_v1_build_support.py \
      --joint-report /path/to/production-exec-plan-native-r2/report.json \
      --output /new/exec-commit-prepare-native

    python3 -I -S -B tests/test_disk_init_exec_commit_prepare_v1.py \
      --native-report /new/exec-commit-prepare-native/report.json \
      --output /new/exec-commit-prepare-observed

    python3 -I -S -B tests/test_disk_init_exec_commit_prepare_v1.py \
      --replay-report /new/exec-commit-prepare-observed/report.json \
      --output /new/exec-commit-prepare-replay

    python3 -I -S -B tools/package_disk_init_exec_commit_prepare_v1.py \
      --build /new/exec-commit-prepare-native \
      --observations /new/exec-commit-prepare-observed \
      --replay /new/exec-commit-prepare-replay \
      --output validation/disk-init-exec-commit-prepare-v1-YYYYMMDD

The capsule preserves absolute recorded paths and external qualified toolchain
and joint-build dependencies. It is not declared independently relocatable.
