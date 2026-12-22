# Current103 ordinary root metadata guest consumer

The consumer runs ordinary user programs against one explicitly supplied,
fully verified 103-object image. Each profile uses PC and Q35, two program
variants, ext2 block sizes 1024/4096, 64/32 MiB RAM and absent/1024-byte loader
modules, for four boots of the same image.

| Profile | Variants | Planned syscalls / returns | Metadata calls |
| --- | --- | ---: | ---: |
| root | e/f | 66 | 62 |
| metadata | a/b | 146 | 90 |
| owned-paths | c/d | 122 | 70 |

These are workload counts, not execution evidence. Source tests and assembled
process ELFs earn zero guest executions. A qualification report requires four
successful cases with actual QEMU launches, return counts, raw memory dumps and
complete QMP journals. All three profiles require 12 real boots; completing one
profile does not qualify the others.

## Native prerequisites

The original 101 objects retain their order and exact bytes. Slot 101 is the
ordinary root frame, exporting native_vfs_frame_path_stat_root_bridge and
native_vfs_resident_path_stat_root_bridge. Slot 102 is the active owned caller,
exporting native_disk_init_path_stat_root_owned_frame. The old current102
getcwd object is a derivation source and is not another linked object.

Before creating programs or starting QEMU, the consumer verifies the complete
image and matching transport report, including all 29 transport bindings,
25 observer calls and four stack proofs. It then independently binds complete
relocated text in both final ELFs for retained slot 75, both new slots and the
original metadata providers. Both owned callers must target the same retained
native_vfs_open_packet and native_vfs_newfstatat providers. The new ordinary
fallback target and retained privileged native_disk_init_vm_frame import are
checked explicitly. A missing ancestor or failed gate leaves case_attempts zero.

## Independent workloads and expectations

Every program uses the original disk_init_owned_stat_runtime_support.user_program.
The root profile supplies rows through its existing explicit-rows interface.
The a/b and c/d programs, plans, original case runner and expected oracle remain
unchanged. No existing module globals are replaced.

The new module preserves the complete original memory predictor statements,
checked structurally against the original function. Its separate namespace
selects test_x86_vfs_path_stat_root.expected for ordinary stat/lstat, and packs
virtual-directory records with independent root_stat_bytes(). Regular files
keep the ordinary serializer. Owned metadata keeps the unchanged newfstatat
specification and its current-directory/root serializer.

Variant e has 13 metadata calls and final full-width getpid. It covers slash-only
roots, high bits in stat/lstat numbers, 63-slash capture, leading slashes before
files, pathname/output overlap and the final complete 144-byte output interval.
Variant f has 18 metadata calls and getpid: three publications and 15 refusals.
It covers missing NUL at 64 bytes, empty/missing/reserved/trailing components,
NULL/full-width pointers, page-end capture, one-byte-too-late output and
lookup-before-output error order. Ordinary newfstatat remains a regression.

Fifteen of the 31 e/f metadata cases distinguish the old ordinary provider by
status or output bytes. Source tests demonstrate this and require the complete
old memory predictor to reject the new root workload.

## Observations and scope

The original read-only observer checks complete return records, intermediate
snapshots, the full legacy page, canonical VFS state, VFS frame context,
private/planner requests and plans, initial user frames and relevant complete
anonymous physical pages. Physical addresses derive from the actual loader
description plus independent allocation/request models; native replies and
observed page-table bytes do not supply expectations.

The consumer additionally compares the last 40,960 bytes of the 122,880-byte
active context with zero. This covers the tail beyond the retained observer's
81,920-byte range. A refusal test changes a real captured tail byte.

The root-only profile does not claim owned pathname/output usercopy, seek-based
cursor validation, partial-copy coverage, fault recovery or complete per-call
kernel-state observation. Ordinary refusal/root-record counters are separate
from the old owned-metadata counters. Original regression profiles retain their
original bounded scope. Full Linux acceptance stays HOLD and default runtime
integration stays false.

## Run and replay

Supply completed matching image/transport reports, the qualified QEMU wrapper
and its pinned binary, and a fresh output directory:

    python3 -I -S -B tests/test_disk_init_path_stat_root_current_runtime.py \
      --profile root --image-report /absolute/path/link-report.json \
      --transport-report /absolute/path/transport-report.json \
      --qemu /absolute/path/runtime/run-qemu \
      --qemu-binary /absolute/path/runtime/usr/bin/qemu-system-x86_64 \
      --output /absolute/path/fresh-campaign

Use metadata and owned-paths in separate fresh directories for the unchanged
regression cohorts. tools/disk_init_path_stat_root_current.mk supplies the
corresponding targets through explicit PATH_STAT_ROOT_CURRENT_* variables.

Saved verification accepts only the completed report:

    python3 -I -S -B tests/test_disk_init_path_stat_root_current_runtime.py \
      --verify-only /absolute/path/completed-campaign/report.json

Replay rechecks source/tool identities and snapshots, full image/transport and
ancestor bindings, exact program inputs/argv, QMP journals and complete expected
observations. Temporary replay outputs are compared byte-for-byte. Replay adds
zero guest boots, zero native owner calls and zero compiler invocations.

Source/oracle/refusal checks:

    python3 -I -S -B tests/test_disk_init_path_stat_root_current_runtime_support.py -v

These tests assemble/link two real process input ELFs and predict their complete
memory effects in Python. They do not execute HIA or boot QEMU. Actual guest
qualification remains dependent on a successful recorded campaign.
