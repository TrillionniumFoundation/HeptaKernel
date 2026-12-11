# Native HIA resident VFS bridge qualification

**PASS for the stated resident host and CPL3 composition. Full Linux acceptance
remains HOLD.** Code, runners, Make targets and shared pinned-toolchain CI are
frozen at `846b1db340406866003ea15245118ba1b06ac9c1`. The prior syscall baseline
and evidence remain at `679502bd4ae7f54daabe93a9b154b4865d23cc15`.

The HIA function receives saved128, user4096 and context13536. It creates the
packet, stages the page, calls common VFS dispatch and copies the reply while
retaining full-u64 results. Namespace96/packet224/arena4192/state9024 use the
unchanged disjoint profile. Frame adaptation remains outside the bridge.
Actual ext2 imports initialize the state first.

## Formal results

| Observation | Result |
|---|---:|
| Host bridge / import / exact-length refusal calls | 100 / 4 / 6 |
| Total host native calls | 110 |
| Host file bytes independently reconstructed | 14,544 |
| PC/Q35 positive boots over 1/4 KiB ext2 | 4 |
| Missing-second-file refusals before user entry | 2 |
| Actual SYSCALL entries and complete CPL3 returns | 88 / 88 |
| Actual outer native bridge calls and returns | 88 / 88 |
| Guest file bytes independently reconstructed | 12,772 |
| Full guest context bytes compared | 2,625,984 |
| Canonical-state bytes, included within context totals | 1,750,656 |
| User and neighbor bytes compared | 1,130,496 |
| Complete saved / raw-frame bytes compared | 12,032 / 29,120 |
| Paging entries independently checked | 18,432 |
| Native sector reads / polls | 49,152 / 201,532 |
| Full DMA bytes compared | 221,184 |
| Full snapshots and backing disks, each | 25,165,824 |

The ordinary graph passes gate32 with 27 objects, 62 ABI records and 40 rel32
calls. Six separately bound objects bring the actual graph to 33 objects and
1,026,808 native text bytes. The bridge is 2523 text bytes. Seven external CALL
sites, all sealed objects, relocations and both ELF64/ELF32 load formats bind.

The [independent review](independent-review.md) reconstructs complete outcomes
from raw filesystem data and a separate FD/OFD model. Shared cursors, pread,
EOF, close/reuse, 4,294,967,309 seek and exact errno encodings agree. The
[structured review](independent-review.json) has no blocking mismatch. All 174
distinct formal source inputs are retained and reread: guest inputs count173,
nested native inputs171, and host inputs140 including its separate runner.

## Evidence and extraction

| Archive | Files | Original file bytes | Archive bytes |
|---|---:|---:|---:|
| `host-evidence.tar.xz` | 1419 | 44,549,410 | 1,707,552 |
| `guest-evidence.tar.xz` | 2165 | 113,684,964 | 1,861,324 |
| `iteration-evidence.tar.xz` | 1413 | 52,990,390 | 1,477,168 |
| `profile-selection.tar.xz` | 9 | See its JSON index | 3,012 |

Every archive member is read back with exact size and SHA256 comparison;
formal and smoke packages also preserve and compare file modes. Each archive
is stored in one file. Host root is `host/`; formal guest root is
`native-ext2-vfs-bridge-r1/`. The original reports are also copied without edits
as `host-report.json` and `guest-report.json`. The guest archive includes all
2156 manifest artifacts and nine otherwise-excluded reports/manifests.

```text
host      1b6e12855b6608670e618370575db50807b9381e02fc379b4f65c93fba5f235c
guest     182d108898d7b72517d586b7c7df78d3ce90a08a0350636426d6cc019fbd181d
iteration 875771263233a0c8c3c8502f7842e508faa3aaa2533d29a3f9de155cab4734e0
profile   18161386f130b943f91ece790c93e344359d6f35e71e08ebd07475f479895120
```

Verify these SHA256 values against the package/index, then use `tar -xJf` in a
fresh directory. Paths in original reports describe the qualification host;
use retained indexes and archive-relative paths when replaying elsewhere.
Shared inputs preserved in several campaigns are not extra runtime operations.

The first PC smoke passed 22 calls but is development-only and contributes zero
to the formal boots. Its raw directory and referenced native build are retained.
The freeze receipt records seven new sources, four unchanged baseline sources
and explicit Python optimization refusal. The profile-selection archive keeps
the same function body under subviews and disjoint headers, the subviews refusal
and two identical successful disjoint objects. These compiler records add no
runtime calls. The older host prototype is listed as development in the host
package; formal host evidence is the actual-repository host-r1 campaign.

## Scope retained by the review

Every admitted bridge call copies the entire mapped user4096 page, including
zero count, EOF and syscall errors. Faultable, lazy and no-touch usercopy are
unqualified. Unexpected helper failure returns `-EIO` without rollback after
VFS publication. Shape refusals use ordinary allocated roots and length changes.

Only the outer bridge call/return is dynamically counted. Internal calls bind
statically without runtime counters or intermediate arena dumps. Host traces
retain payloads but only boolean guard/address checks. Guest dumps retain actual
guards and physical intervals: the left user sentinel is adjacent to physical
backing through its low identity alias; the right is also adjacent to the user
VA. These are not two virtual guard pages.

This is one synchronous BSP owner over two private copies of at most 4096 file
bytes, explicit aliases and stable mappings. Mounted ext2, demand device reads,
persistent writes, general process ownership, scheduling, SMP, file exec,
DMA release/reuse and default boot remain open. Linked providers receive no
execution credit for syscall numbers absent from this campaign.

The [whole-project receipt](whole-project-closure.json) freezes the code
commit's 1659 candidate inputs: 325 HIA target sources and 40 non-HIA target
sources. All 17 gates, 347 source-family obligations and 422 syscall-table rows
remain pending, with no evidence-hash diagnostics. That receipt uses the
manifest at the code commit before adding this capsule's references; the
new references and [summary](summary.json) preserve every completion status.
