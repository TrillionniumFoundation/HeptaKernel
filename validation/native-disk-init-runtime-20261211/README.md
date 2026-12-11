# Standalone disk-init runtime qualification

This capsule qualifies code commit
`5b9a519dbfcf90d6f6806c766ed58f31645a9138`, including native boot-memory v2
from `baba80f0f52e7e52790b5d9dde04f2c70bfa4857`. The default build now produces
an independently built disk-init kernel. It admits the actual Multiboot memory
handoff, retains disjoint storage resources, reads a native VirtIO snapshot,
imports two resident files, loads the disk's `/bin/init` and keeps native VFS
state across subsequent CPL3 syscalls.

The result is **PASS within the documented fixed single-process contract**.
Full Linux acceptance remains **HOLD**. The [runtime contract](../../docs/disk-init-runtime.md)
and [build guide](../../docs/build.md#build-the-standalone-disk-init-runtime)
describe the seven pinned compiler profiles, physical reservations, fixed ELF
layout and explicit `foundation` target.

## Formal execution

Every case below uses the same 1,275,396-byte ELF32 image, SHA256
`b2362cf6b26a6fd0707fccf363515952752c70e36ffd94204d3e92e5b7f69950`.
The kernel and observer freeze before the independent disk programs are
created. The runtime contains no user program, expected-result table, fixed
syscall quota, user completion interrupt or successful debug-exit path.

| Case | Boots | Actual syscall and CPL3 returns | Result |
| --- | ---: | ---: | --- |
| PC/Q35, 1 KiB ext2, program A | 2 | 132 | PASS; 66 per program |
| PC/Q35, 4 KiB ext2, program B and small loader module | 2 | 176 | PASS; 88 per program |
| PC/Q35, missing second resident file | 2 | 0 | Native import refusal; zero unpublished canonical state |
| PC/Q35, invalid ELF magic | 2 | 0 | Native ELF refusal; earlier successful import retained |
| PC, actual 8 MiB RAM | 1 | 0 | Native `-ENOMEM` before device initialization |
| Q35, actual 2 MiB module overlapping DMA | 1 | 0 | Native `-EBUSY` before device initialization; module unchanged |

The formal total is **10 boots and 308 complete syscall/bridge/CPL3 returns**.
Eight admitted disk paths complete 65,536 native sector reads. Independent
review compares the complete 33,554,432 snapshot bytes and all ten backing
disks, 30,720 page-table entries, final resident roots, actual loaded code,
four data pages, stack and final native frame. The actual returned file data
totals 44,734 bytes. All 49,280 bytes of user return records and 308 user-page
digests are independently reconstructed.

Intermediate kernel contexts and intermediate user pages are not retained
bytewise. The page digests do not establish bytewise intermediate-state
identity. The bridge's internal steps have static bindings but receive no
separate dynamic call-count credit. QMP stops and terminates the external
test's own emulator; it does not implement a kernel exit service.

## Native memory and executable binding

The final three-root memory API passes **105 actual host calls**: 23 successful
admissions, 59 ordinary refusals and 23 refusals to reuse a published receipt.
The independent model recomputes all 1,655,006 work bytes, including scratch
and deliberately shortened roots, 447,102,778 guarded-root before/after bytes,
40,320 guard bytes, 419 E820 queries and 120 reservation queries. It additionally
recomputes the complete 163,840 work bytes from the ten real boot handoffs.

The final image binds **42 native objects and 1,208,929 object-text bytes**.
The original closed graph uses 32 objects, 67 ABI records and 40 rel32 calls.
The memory graph uses four objects, seven ABI records and three rel32 calls.
Six privileged terminals bind separately. All native text, declared imports,
ELF64/ELF32 load bytes, physical roots and 13 external assembly CALL sites are
checked. No existing gate was enlarged and no unified 42-object gate is claimed.

The source binding verifies 183 distinct formal host, guest and cache inputs
against the exact committed bytes. The full-project snapshot contains 1,681
source inputs, 327 HIA sources and 41 non-HIA target sources. All 17 full-system
gates, 347 source-family obligations and 422 x86 syscall rows remain pending.
The closure command returns 2 / HOLD with no broken evidence references.

## Default build and verified cache

The final cache campaign retains the complete selected build, publication
request and logs, verification logs, before/after reports and images, and the
actual bare-Make command. A changed source request selects a new immutable
revision. A repeated request revalidates that revision and preserves its
report and both images. The selected ELF32 is byte-identical to the formally
executed runtime image. Stable symlinks resolve to that same selected revision.

The build report remains `BUILT / runtime_qualified=false`; execution evidence
belongs to the separate formal guest campaign. Earlier build and guest reports
also retain their original `default_kernel_replacement=false` field. The
subsequent default-target change is established by the actual bare `make` in
[cache-report.json](cache-report.json), rather than by rewriting those reports.
Cache checks add no boots or native-call counts to the formal totals.

## Retained evidence

| Record or package | Contents |
| --- | --- |
| [summary.json](summary.json) | Scoped results, case counts, source hashes, package identities and remaining limits |
| [independent-review.md](independent-review.md), [JSON](independent-review.json) | Independently recomputed outputs, complete bindings and qualification boundaries |
| [guest-report.json](guest-report.json), [guest-package.json](guest-package.json) | Unabridged formal report; 3,243 files containing the full ten-case run and runtime build |
| [memory-host-report.json](memory-host-report.json), [memory-host-package.json](memory-host-package.json) | Final 105-call host run, raw roots, addresses, guards, full native build and development records |
| [cache-package.json](cache-package.json) | 1,583 files / 52,818,184 raw bytes covering the final cache and bare default build |
| [iteration-package.json](iteration-package.json) | 4,392 files preserving failed, corrected, filtered and partial runtime iterations |
| [cache-development-package.json](cache-development-package.json) | Earlier successful build/cache operations for the v1 image; development only |
| [memory-v1/memory-host-package.json](memory-v1/memory-host-package.json) | Original 76-call v1 host evidence, retained byte-for-byte; superseded contract |
| [source-binding.json](source-binding.json), [candidate-source.json](candidate-source.json) | Exact component and complete-project source identities |
| [full-closure.json](full-closure.json) | Source-bound whole-Linux HOLD result and its original stdout/stderr hashes |

The formal guest archive SHA256 is
`3d69af8125c0f5334816eb17ca8c861e608c48c3353afdfbdb3226efe1fb1742`.
It has four ordered parts. The runtime iteration archive SHA256 is
`6f89e908ae4e481c56be38baa2babfeb3bdc8ea9085fbbba0e606d9d1fb01d8c`
with three ordered parts. Final cache archive SHA256 is
`18b6ab1bafb1ae86237b43be09ff783d4c9b32387e338b9ef1b563eb853c94e0`.
Each package and index records individual sizes, hashes and modes. All members
were read back and compared with the complete original files before upload.
Ordered split parts reassemble to the listed archive hash.

For example, reconstruct the formal archive from this directory:

```bash
cat guest-evidence.tar.xz.part-001 guest-evidence.tar.xz.part-002 \
    guest-evidence.tar.xz.part-003 guest-evidence.tar.xz.part-004 \
    > /tmp/heptakernel-disk-init-guest.tar.xz
sha256sum /tmp/heptakernel-disk-init-guest.tar.xz
tar -tJf /tmp/heptakernel-disk-init-guest.tar.xz
```

The embedded paths identify the original run locations. Source inputs and
commands are retained for reproduction; references to those original paths
do not make the archive a relocatable preconfigured toolchain installation.

## Development findings and remaining work

Three findings are preserved separately and excluded from formal totals.
First, the original low-memory-only owner correctly refused real high-address
loader strings. V2 adds an independently bounded post-image read-only root and
admits its RAM before reading it. Second, an initial frame aligned only to
eight bytes hit the native entry guard before CPL3; the bootstrap now aligns
it to sixteen bytes and the builder asserts that property. Third, the first
external collector assumed the module table was low; the actual high table
required the same low/extra distinction. The corrected observer reran the
complete formal matrix without changing the final runtime image.

The runtime still assumes one BSP, exclusive resident roots, stable mappings
and a fixed two-segment ELF layout. It stages the entire 4 KiB copy window on
every syscall. It does not qualify faultable or short copying, zero-length
no-touch behavior, general processes, scheduling, Linux exit, execve, dynamic
linking, mounted ext2, per-read device I/O or persistence. Successful import
is retained on later ELF refusal. Pending device resources remain owned on
fail-stop; device reset and safe recycling remain open. Diagnostic exception
handling applies after IDT setup, with early CPU and mode-switch prerequisites
still explicit. Cache power-loss durability and failure injection are not
qualified. All broader Linux and pure-HIA gates remain open.
