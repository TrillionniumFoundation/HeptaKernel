# Compact ext2 in complete current103: static evidence

This records a separate 103-object candidate and its public static verifier. Only object index 27, native_disk_exec_parser, changes. Both public-name adaptations are compiled twice. The original object equals the frozen slot, the compact object has the qualified ordinary machine text, and all other 102 complete native object bytes and their order remain identical.

The original current103 verification entry passes before composition and during saved verification. All 174 native relocations, every allocated observer byte and relocation, all final profile metadata bytes, provider interfaces, normal returns and the original complete boot/callback stack gates are checked. The original observer, linker template, metadata selectors, stack policy, frozen images and original sources remain preserved.

## Actual complete boot result

| Measurement | Frozen current103 | Compact candidate |
| --- | ---: | ---: |
| Actual synchronous peak | 20,272 | 19,984 |
| Required bytes under unchanged 3x + 4,096 policy | 64,912 | 64,048 |
| Reservation | 65,536 | 65,536 |
| Policy-budget slack | 624 | 1,488 |
| Actual peak headroom under policy | 208 | 496 |

The longest path now begins through ext2_vfs_import. The standalone parser's 2,688-byte reduction does not equal the complete boot reduction: the full graph improves by 288 peak bytes as the bottleneck changes.

Build: 4 ordinary compiler invocations; zero owner, guest or assembler calls. Saved verification: zero compiler, owner or guest calls; it reads immutable bytes, runs the original verification entry and recomputes original static analyses.

## Retained bytes and dependencies

The archive contains every file from the new build, verification and acquisition directories plus all five source files: 725 regular members / 35,044,359 bytes. Every archived member was reread and compared completely with its original. All parts reassemble exactly. Complete reports are inside the archive and separately provided as lossless JSON.xz files; each decompression is compared with the original complete report.

This is a dependency-bearing evidence layer. Restore the frozen current103 evidence, the compact ordinary evidence and qualified toolchains/host tools at their recorded locations before invoking the public verifier. Exact report hashes and identities are in qualification.json; no original gate is skipped. The new complete source snapshots, 103 object snapshots, original observer, linked images, compiler inputs and outputs, command receipts, original gate receipts and new static proofs are contained here.

## Public verification

~~~sh
make -f tools/ext2_readonly_compact_current103_v1.mk verify-ext2-readonly-compact-current103-v1 \
  EXT2_COMPACT_CURRENT103_SAVED_REPORT=/path/to/ext2-readonly-compact-current103-static-r1/report.json \
  EXT2_COMPACT_CURRENT103_REPLAY_OUTPUT=/path/to/fresh-verification
~~~

Original static-proof assumptions and limitations remain in force. No QEMU, new guest entry, physical page publication, execution terminal or default runtime adoption is performed. Full Linux acceptance remains HOLD.
