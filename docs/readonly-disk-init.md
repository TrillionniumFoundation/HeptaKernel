# Disk-init on read-only virtio media

The standalone disk-init build now composes its snapshot owner with
[`x86_virtio_blk_legacy_access.hepta`](../src/x86_virtio_blk_legacy_access.hepta).
The kernel can load its ext2 snapshot and `/bin/init` from a virtio disk whose
actual backend and offered feature prohibit writes. Writable disks continue
to use the same kernel image and retain their previous zero-feature behavior.

The snapshot owner, physical reservations, 512-byte request width, file parser
and private resident VFS contract are unchanged. Only the admitted storage
access-mode driver changes. Its context is versioned as `VBLK0003`; the device
and context must agree on exactly the offered RO bit. The original legacy and
FLUSH sources remain available without modification.

This provides read-only media transport. The imported `alpha` and `beta` files
are still private resident copies, and the runtime still lacks a mounted ext2
filesystem and disk writeback. A writable RAM copy does not imply a writable
backing disk.

## Actual runtime qualification

The complete read-only campaign passes ten boots with one frozen kernel image.
It was repeated from a clean projection of commit
`7c37bd9b6fd4bd5b403907b2ccc7ab1b30d4987d`, with the full new runtime evidence
retained in the repository:

| Cases | Boots | Observation |
| --- | ---: | --- |
| PC/Q35, independent init programs over 1/4 KiB ext2 | 4 | 308 actual syscalls and full CPL3 returns |
| Missing second VFS file and invalid ELF, PC/Q35 | 4 | Existing diagnosed publication boundaries preserved |
| Actual 8 MiB RAM and overlapping loader module | 2 | Device initialization refused at memory admission |

Both file and raw block nodes explicitly select read-only operation and
disable automatic access fallback. Eight admitted boots independently expose
the offered RO bit and negotiated feature value 32 in raw driver-context
dumps. Each completes 8,192 native sector reads; all eight complete 4 MiB
snapshots match their independent backing disks. All ten backing disks retain
their complete original contents, including the two memory-refused boots.

The external observer generates the disks and programs after freezing the
runtime, records returned registers and memory, and stops its own QEMU
processes. The kernel does not receive expected syscall results or an observer
completion token. The local campaign produced 1,704 artifacts and bound 182 source inputs.

The same image has a separate writable-media campaign. Its SHA-256 is
`5fa2b3a3c9471faf64b0b84aff003b90f45b01a8710de74259b1e7ac7516cd0c`.
This checkpoint also contains the native frame bridge; its internal calls are
not counted as independently observed entries by this campaign.

## Snapshot boundary qualification

A separate read-only snapshot campaign passed six PC/Q35 executions: a
17-sector range starting at sector five, the complete 16,384-sector maximum,
and an out-of-capacity request. It completes 32,802 native reads. The full
selected bytes, disk preservation and boundary canaries are checked. The
maximum cases exercise real 1,024-position queue wraps. Capacity refusals
preserve the caller's snapshot output and submit no read request.

These six executions validate the shared snapshot composition and are separate
from the ten default-runtime boots. They do not imply additional syscall or
whole-Linux coverage. Their original raw archive was lost during an executor
disconnect; they were not repeated in the runtime evidence recovery below.

## Reproduction

After supplying the seven pinned compiler paths documented in
[`build.md`](build.md), run:

```sh
make test-disk-init-runtime-readonly \
  QEMU=.toolchain/bin/qemu-system-x86_64 \
  QEMU_BINARY=.toolchain/qemu-root/usr/bin/qemu-system-x86_64
```

An already built, verified runtime report can be tested directly:

```sh
python3 -B tests/test_disk_init_runtime.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu .toolchain/bin/qemu-system-x86_64 \
  --qemu-binary .toolchain/qemu-root/usr/bin/qemu-system-x86_64 \
  --readonly-media --output build/disk-init-runtime-readonly-guest
```

The existing ext2/VFS workflow now includes both media modes. Local execution
does not establish a successful remote workflow run. The
[evidence retention record](../validation/readonly-disk-init-20261211/README.md)
records the recovered ten-boot runtime campaign and the earlier interrupted
archive upload. The fresh read-only runtime archive retains every runtime
artifact and selected rebuild proofs; its image hash matches the complete
common build and writable campaign preserved in the native frame-bridge
capsule. The six earlier standalone snapshot executions still have no retained
raw archive. Reproduce the runtime campaign with the commands above.

One BSP, one fixed-layout process, eager resident copies, no scheduling,
no Linux exit, no `execve`, no mounted filesystem and all whole-Linux
acceptance gates remain unchanged limitations.
