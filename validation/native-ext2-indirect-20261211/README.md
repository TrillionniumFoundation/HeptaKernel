# Native ext2 complete pointer-tree evidence — December 11, 2026

All seven source-bound campaigns pass. Full Linux acceptance remains **HOLD**.
See [the implementation and reproduction guide](../../docs/ext2-indirect.md).

The native reader reaches all direct/single/double/triple regular-file mappings.
Only `map_block` and `read_preflight` changed; 17 other functions are identical.
Every nonzero pointer level receives existing range/allocation checks, zero
subtrees produce zeros, and preflight remains before all output stores. The
importer retains the current parser body with only its entry definition renamed.

## Qualified results

| Campaign | Result | Original report |
| --- | --- | --- |
| Full-tree host | 198 calls; 192 external spans; 3,364,728 file bytes + 288 stat bytes | [Host](host-indirect-report.json) |
| Existing parser host | 476 calls; 378,424 file bytes + 2,256 stat bytes | [Parser regression](host-read-regression-report.json) |
| Existing VFS host | 476 calls: 184 import + 292 unchanged-owner; 204 expected refusals | [VFS regression](host-vfs-regression-report.json) |
| Full-tree device | Six boots; 396 calls; 6,730,032 returned file/stat bytes | [Guest](guest-indirect-report.json) |
| Existing device reader | Six boots; 48 calls | [Read regression](guest-read-regression-report.json) |
| Existing disk ELF | Four actual CPL3 executions + two exact format refusals | [ELF regression](guest-exec-regression-report.json) |
| Existing disk-to-VFS | Four positive chains + two atomic second-file refusals; 82 operations | [VFS guest regression](guest-vfs-regression-report.json) |

Totals: 1,150 host calls, 24 PC/Q35 boots, 196,608 native sector reads,
100,663,296 bytes each of complete backing disks and resident snapshots.
The new guest compares 13,492,896 before/after output bytes and 101,376 request
bytes, alongside complete guards, native code/call/load bindings and paging.

The [summary](summary.json) binds 58 final runtime source inputs. Separate
records cover [source changes](source-delta.json), [independent review](independent-review.json),
[assertion guards](assertion-guards.json), [iteration history](iteration-notes.json)
and [whole-project closure](whole-project-closure.json). Closure is an inventory
and evidence check; pending Linux obligations remain pending.

The host uses e2fsprogs as an independent span oracle. A separate reviewer
decodes the raw inode/pointer trees and bitmaps without project expected-data
helpers. Native code and request geometry freeze before disk payload generation.
The C oracle is never linked into target images.

## Complete original artifacts

The packages retain **4,241 files and 336,804,044 original bytes**. Every archive member was reread for path, size, mode and SHA-256. Reports keep their original execution paths; indexes identify relative archive members.

| Package | Files | Original bytes | Compressed bytes |
| --- | ---: | ---: | ---: |
| [guest-exec-regression](guest-exec-regression-package.json) | 559 | 54,346,064 | 696,984 |
| [guest-indirect](guest-indirect-package.json) | 778 | 69,160,057 | 1,114,384 |
| [guest-read-regression](guest-read-regression-package.json) | 358 | 59,383,913 | 736,432 |
| [guest-vfs-regression](guest-vfs-regression-package.json) | 758 | 62,845,422 | 888,016 |
| [host-indirect](host-indirect-package.json) | 955 | 21,897,287 | 781,764 |
| [host-read-regression](host-read-regression-package.json) | 284 | 46,931,702 | 6,292,060 |
| [host-vfs-regression](host-vfs-regression-package.json) | 549 | 22,239,599 | 1,664,740 |

Each package receipt identifies the archive, index, report and hashes. The parser-host archive has four ordered pieces; join them before opening:

```sh
cat host-read-regression-evidence.tar.xz.part-* > host-read-regression-evidence.tar.xz
sha256sum host-read-regression-evidence.tar.xz
```

Expected whole SHA-256: `e25c325002e1bf1bd1e2f41c9edf0add863e371947bf2a0550c4c93a8e5ec214`. Other archives are single files. High logical sizes live in ext2 inode metadata; giant host sparse payloads were not expanded into these packages.

## Scope and publication

The 4 KiB raw tree reaches 4,402,345,721,856 bytes; pinned Linux x86-64 policy caps `s_maxbytes` at 2,196,873,666,560. High-end fixtures qualify structural traversal, not Linux maximum-file-size equivalence. Direct/single directory, one-MiB request, one-GiB image and two-4-KiB resident inode limits remain.

The new guest invokes the parser at CPL0. Existing disk ELF execution is a separate regression. No new syscall, mount, persistent write, process/SMP ownership or default-boot claim follows. New tree cases use ordinary clean filesystems; per-level refusal propagation was reviewed structurally without new malformed-image cases.

Implementation commit: `d712b0d8856c48cb6ef5c628628a86b284f84e08`. Reproduction and CI commit: `c5d3f2224992437c493772bb1a6ec2983bc40154`. Local PASS records remain separate from remote CI status.
