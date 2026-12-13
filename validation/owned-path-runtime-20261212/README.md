# Bounded owned pathname checkpoint

This checkpoint qualifies pathname input for stat/lstat/newfstatat in the
single-process, two-file disk-init runtime. It does not close complete Linux,
general pathname or usercopy acceptance. Full Linux acceptance remains HOLD.

All 20 PC/Q35 boots use one 77-object ELF32 image, SHA-256
`ecf3e6bfa6c50c05284e36f9e65a37df19310dad52f675b86af5f44ffcafff8a`.
The programs complete 674 actual SYSCALL entries and 674 returns. The original
64 native objects are retained; no additional provider is introduced by
pathname capture.

| Campaign | Boots | Syscalls / returns | I/O or metadata output bytes | Additional pathname input bytes |
| --- | ---: | ---: | ---: | ---: |
| Owned pathname input | 4 | 122 / 122 | 4,078 | 3,382 |
| Existing pathname metadata output | 4 | 146 / 146 | 3,900 | 128 |
| Owned sequential I/O | 4 | 116 / 116 | 26,090 | 0 |
| Owned positional I/O | 4 | 150 / 150 | 26,408 | 0 |
| Owned fstat output | 4 | 140 / 140 | 3,324 | 0 |
| Total | 20 | 674 / 674 | 63,800 | 3,510 |

The pathname campaign observes 66 owned-path requests among 70 metadata calls,
including ten noncontiguous input transfers and six owned-path requests with
legacy metadata outputs. Its separate native-caller campaign passes 102
entries and 408 instrumented import calls, comparing 8,789,952 complete root
bytes. The preceding 582 caller cases remain passing. Host callbacks do not
count as actual privileged copying or actual metadata-provider execution.

The image includes the independently integrated 65,536-byte boot stack and
mandatory synchronous stack proof. The proved bound is 20,032 bytes;
`__kernel_end` is `0x3cc000`, leaving 208,896 bytes before the DMA reservation.
The syscall, IRQ and fault stack reservations are unchanged. The boot proof
retains its entry assumptions and does not prove syscall/interrupt nesting.

`report.json` records source identities and campaign summaries. The indexed
compressed originals retain complete build reports, objects and linked images;
full guest memory dumps, traces, programs, disks and observer reports; source
snapshots; and both native caller campaigns. Every archive member is read
back and checked against `original-file-index.json.gz`. Absolute paths in the
original reports record execution provenance; the index maps each file to its
portable archive member. The locked compiler and QEMU runtime identities are
external prerequisites, recorded separately by the reports and repository
locks.

The archive is stored as ordered 2 MiB parts. Concatenate the ten zero-padded
`originals.tar.xz.part-*` files in filename order. The resulting 20,709,088-byte
archive must have SHA-256
`d25caa574aa97fc515d542086adcad9dcdddc8e5340538e42714eb1130ed0e78`.
The receipt records each part's independent digest and verifies the ordered
concatenation against the original archive.

See [the contract and commands](../../docs/native-disk-init-owned-path.md) for
the exact supported scope, bounded-name behavior, build targets and source
binding rules.
