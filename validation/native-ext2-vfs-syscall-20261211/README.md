# Actual disk files through native CPL3 VFS syscalls

The formal six-boot campaign passes. Four PC/Q35 positives execute **88 actual
SYSCALL entries and 88 full CPL3 returns**; two second-file ENOENT cases refuse
before user entry and retain the complete zero 9,024-byte state. Full Linux
acceptance remains **HOLD**.

The [implementation guide](../../docs/native-ext2-vfs-syscall.md) documents the
32-object composition, compiler profiles, memory layout and reproduction.
[Original report](report.json), [source-bound summary](summary.json),
[independent review](independent-review.json) and [whole-project check](whole-project-closure.json)
are separate records. The six-boot result is not a whole-system Linux result.

## What executed

Native HIA owns virtio snapshots, ext2 imports, raw capture/return, frame
adaptation, packet/staging, syscall normalization and descriptor/file decisions.
Assembly carries fixed views, sequences the native callback calls, sets up
boot/page tables and records observations. There is no embedded file payload
or assembly syscall-number dispatcher. Both boot variants freeze before six
independent actual disks are created.

Each positive program makes 22 calls: open/CLOEXEC, ordinary reads, dup/shared
cursors, positional reads, relative/end/full64 seek, short read, EOF, beta's
3,073-byte read, zero count, close/EBADF/reuse and unsupported-call ENOSYS.
The full-width seek result is 4,294,967,309. Independent reconstruction confirms
3,193 returned file bytes per positive, 12,772 total. Namespace aliases select
two imported resident inode copies, each at most 4,096 bytes.

| Complete comparison | Bytes |
| --- | ---: |
| Canonical state | 1,750,656 |
| Private arena | 1,106,688 |
| User and neighboring page | 1,130,496 |
| Raw capture/return frames | 29,120 |
| DMA reservations | 221,184 |
| Native disk snapshots | 25,165,824 |
| Backing disks | 25,165,824 |

Six native snapshots complete 49,152 sector reads. The complete report also
retains packet/register/result roots, guards, IF/DF, GS descriptors, 18,432
paging entries, physical intervals and native CALL/ELF load bindings. All
169 source inputs and 1,954 listed artifacts are reread.

## Complete original evidence

| Package | Files | Original bytes | Archive bytes |
| --- | ---: | ---: | ---: |
| [Formal campaign](package.json) | 1,962 | 102,309,832 | 1,844,428 |
| [Development history](iteration-package.json) | 1,434 | 59,472,692 | 2,066,792 |

The [formal archive](evidence.tar.xz) includes every manifest item plus eight
report/manifest files excluded by the runtime manifest's basename filter,
including six nested native reports. It preserves objects, source snapshots,
compiler qualifications, both boot formats, real disks, expectations and raw
traces. Every member is reread for path, mode, size and SHA-256.

Formal archive SHA-256:
`e9fdb83a2809a99958e098d4df5011a7adf722ff2b06f092a1dd5e269a569d00`.

The [iteration archive](iteration-evidence.tar.xz) retains the first failed
smoke, repaired development smoke and their original native build. The first
attempt faults at the unmapped snapshot left guard `0x7fffe0` before snapshot
submission. [Iteration notes](iteration-notes.json) retain hardware evidence,
source identities and the exact supervisor RW/NX leaf repair. The repaired
smoke has `runtime_qualified=false` and contributes zero formal cohort boots.

Iteration archive SHA-256:
`602e8a75e6626eed3784daf9befa2805e2df0c72bd43ca3e4e6f20d93c1520de`.

## Scope

Every syscall eagerly stages the entire mapped, owned 4 KiB user page in and
out. Zero count and EOF do not qualify absence of page access or copy-fault
recovery. Device DMA/context and snapshot ownership remain active and disjoint
from user backing. There is no reset/release inference after import.

Mounted ext2, per-read disk access, persistent writes, general process ownership,
faultable usercopy, scheduling, SMP, exec composition and default boot remain
open. Code commit: `98a291d1f04553519fc69bb4874a30aa6ee3c80e`.
Retained local PASS and independent review remain separate from remote CI status.
