# Original thirteen-profile restoration on ROG

This receipt records a successful integrity restoration of the original thirteen compiler directory snapshots. It does not claim that all thirteen original qualification validators, the default 101-object runtime, or a guest passed.

The original archive was read on ROG. Every one of its 14,192 payload files (320,496,320 bytes) was checked against the archive's original manifest before writing into a fresh task directory, then checked again from the restored filesystem. Original file bytes, POSIX modes, reports, and locks were preserved. No thin restored directory was repaired, and no compiler or subject entrypoint was executed by this restoration operation.

## Original material

- Original archive: `HeptaKernel_Qualified_Compilers13_20261221_279157.tar.xz`.
- Archive bytes: 18,824,172.
- Archive SHA256: `fc58a5ef1121a36c8f0a3ceacc1b63bc56719319257e637c578dc6261963fd9d`.
- Original manifest bytes: 5,983,568.
- Original manifest SHA256: `3a17b1f20fc795ff5b8f161fae8310d3298e7608ee4a8c12801b7b90459b55bd`.
- Original path-map bytes: 9,415.
- Original path-map SHA256: `58a6a3364a7303c8d8b8f8a69c1f68791932f0c2028ed9e35842e97b0a010d75`.

The original manifest explicitly limits its qualification closure to `directory snapshot only; actual loader external-path audit is separate`. The raw restoration receipt retains that restriction. This commit contains a manifest summary and the byte-exact original path map; the complete original manifest and expanded profiles remain on ROG. It does not distribute the 320 MB expanded tree or create a new portable compiler capsule.

## Restored profiles

| Profile | Files | Bytes | Builder option |
| --- | ---: | ---: | --- |
| core | 33 | 10,906,190 | --core-compiler |
| kernel | 2,491 | 40,080,310 | --kernel-compiler-dir |
| views | 43 | 8,727,037 | --views-compiler-dir |
| subviews | 45 | 8,988,337 | --subviews-compiler-dir |
| disjoint | 47 | 9,200,529 | --disjoint-compiler-dir |
| capture | 2,763 | 41,435,347 | --capture-compiler-dir |
| user-frame | 2,643 | 41,244,668 | --user-frame-compiler-dir |
| irq | 2,779 | 41,439,373 | --irq-compiler-dir |
| vm-views | 555 | 23,246,114 | --vm-views-compiler-dir |
| user-views | 527 | 22,539,766 | --user-views-compiler-dir |
| anoncall | 499 | 22,707,371 | --anoncall-compiler-dir |
| bootcall | 991 | 25,179,093 | --bootcall-compiler-dir |
| timercall | 776 | 24,802,185 | --timercall-compiler-dir |

The restored root is `/home/qian-qi/heptakernel-runtime101-qualified-20261227-r1`. `builder-arguments.json` preserves the complete, ordered command arguments for the unmodified builder at `b20138c5f3b6f30b4539e76500667dc46f9b9d9b`. The core argument selects `profiles/core/native-compiler`; all other arguments select their complete profile directories.

## Evidence and scope

`restoration-report.json` is copied byte for byte from the completed operation. `restore-profiles13-executed.py` records the exact Python program sent to the durable process. Its original output path is deliberately retained for audit; rerunning it against that existing path is rejected. It reads individual regular archive members and writes new files exclusively, rejecting path escape, duplicate destinations, symlinks, special members, invalid modes, inventory differences, and byte changes. It does not use `extractall`.

`execution.json` binds the program, raw receipt, original material and mapping to durable job `1a2ba72ebf8-49c7-2b47` on configured host `rog`. The restoration process made zero compiler calls, zero subject calls, and zero guest launches. Qualification and runtime experiments are separate operations and require their own receipts. Default runtime installation remains false; full Linux acceptance remains HOLD.
