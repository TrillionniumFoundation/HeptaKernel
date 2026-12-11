# Native HIA virtio block FLUSH and clean restart

The versioned driver `src/x86_virtio_blk_legacy_flush.hepta` extends the qualified
[legacy read/write driver](native-virtio-blk-legacy.md) with device FLUSH. The
original source and ABI remain available byte-for-byte. This complete HIA unit
uses the same unchanged `kernel-tlb.v1` compiler and the same exclusive resident
1,024-entry queue geometry.

## Contract

The entry remains `f0(op, ctx, ctx_bytes, dma, dma_bytes, sector) -> u64`.
Operations 0 through 3 retain initialization, read submission, write submission
and completion polling. Operation 4 submits a flush while idle and requires
`sector=0`. Submission returns zero after publication and notification;
subsequent polling returns one only after observing the completed head and an
OK status byte. Earlier writes must have completed before a flush submission.

The context has a new `VBLK0002` identity. Initialization requires offered feature
bit 9 and negotiates exactly `0x200`; it does not negotiate `CONFIG_WCE` or
silently fall back to the earlier zero-feature contract. The legacy device has
no `FEATURES_OK` step. These are deliberately separate driver/context versions.

The flush request has a 16-byte header with type 4, reserved word zero and sector
zero. Descriptor 0 points directly to descriptor 2, the one-byte writable status.
Descriptor 1 is cleared and not linked. No descriptor refers to the 512-byte
payload, whose bytes remain unchanged through a flush. Request preparation,
ownership publication, the two publication fences and the completion fence
follow the existing read/write ordering. The full original poll implementation
is unchanged.

The caller owns the resident context and DMA region exclusively on one BSP with
interrupts and direction flag clear. After initialization it must not modify
driver state or ring metadata. It may prepare payload bytes only while idle.
Unexpected completion leaves the driver failed and its resources owned; this
contract provides no reset or failure recovery.

## Ordinary qualification workload

The runtime campaign compiles and freezes writer and reader images
before creating either board's independent disk data. For each of PC and Q35,
the writer performs six groups: read a source sector, transform its payload,
write a destination sector, submit and complete FLUSH, then read the destination.
This is 24 requests per writer. Source sectors are `5, 9, 17, 31, 47, 63` and
destinations `80, 81, 82, 80, 81, 82`, with XOR masks one through six.

After normal writer process completion, a fresh QEMU process and RAM image
initialize the device and read sectors 80, 81 and 82 from the same disk path and
inode. The host does not reseed, copy or modify that disk between guests. Both
board pairs therefore have four boots and 54 requests: 30 reads, 12 writes and
12 flushes. The authoritative local campaign passes all four boots with these
exact counts.

The ordinary regular-file backend explicitly enables write caching, uses
threaded I/O, disables direct I/O and sets flush suppression false on both file
and raw block nodes. The device's write-cache property is enabled. This is the
explicit node configuration corresponding to `cache=writeback`; there is no
snapshot overlay or unsafe-cache mode. The full commands and disk identities
are retained.

The host derives every payload and whole-disk expectation from retained initial
bytes after the images are frozen. It checks complete read data, writer final
disk, reader initial disk and reader final disk, together with native-call ABI
receipts and complete context/DMA observations. Used flags/lengths and ISR
diagnostics retain the earlier bounded observation treatment; they are not all
independently predetermined bytes.

```sh
make test-native-virtio-blk-flush \
  HEPTA_KERNEL_COMPILER_DIR=.toolchain/kernel-compiler-r2 \
  QEMU=.toolchain/bin/qemu-system-x86_64 \
  QEMU_BINARY=.toolchain/qemu-root/usr/bin/qemu-system-x86_64 \
  NATIVE_VIRTIO_BLK_FLUSH_OUTPUT=build/native-virtio-blk-flush
```

## What this establishes

The [retained local evidence](../validation/native-virtio-blk-flush-20261210/README.md)
records the complete source, twice-identical native objects, both bound images,
all 84 reported artifacts, 15 frozen source inputs and eight tool identities.
The native object SHA-256 is
`7af4b6e3f2648b356246cde92b6fcab308cbaad8370446a6bcd10e9fdc66329c`.

| Observation | PC pair | Q35 pair | Total |
| --- | ---: | ---: | ---: |
| Successful fresh guest processes | 2 | 2 | 4 |
| Completed requests | 27 | 27 | 54 |
| Read / write / FLUSH | 15 / 6 / 6 | 15 / 6 / 6 | 30 / 12 / 12 |
| Native calls with matching returns | 1,979 | 1,590 | 3,569 |
| Complete read bytes compared | 7,680 | 7,680 | 15,360 |
| Whole-disk bytes compared after guests | 131,072 | 131,072 | 262,144 |
| Retained initialization/completion records | 29 | 29 | 58 |

Whole-disk comparison totals count the 65,536-byte image after each of four
guests; there are two distinct backing disks. Each writer reuses its completed
chain 23 times and each reader twice, without a ring-position wrap. Native-call
totals include variable polling. All guests terminate normally with debug-exit
status 33. The original queue-eight compile-only candidate and the corrected
queue-1,024 compile-only/build-only receipts are retained without runtime credit.

A passing campaign establishes native FLUSH request construction, negotiated
feature use, observed device completion and visibility to a newly started
guest after a clean shutdown. Normal shutdown and host caches can also preserve
data without a flush. Consequently this campaign cannot isolate whether the
flush was necessary or prove host power-loss durability, crash consistency or
filesystem recovery. It performs no abrupt-stop or fault-injection campaign.

The pinned [QEMU block-device implementation](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/hw/block/virtio-blk.c)
submits pending merged writes before `blk_aio_flush`. Its feature handling uses
the accepted WCE/FLUSH bit to choose write caching when `CONFIG_WCE` is absent.
The [block layer](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/block/io.c)
can bypass a host flush when `BDRV_O_NO_FLUSH` is enabled; that flag is explicitly
disabled here. The [threaded file path](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/block/file-posix.c)
calls `qemu_fdatasync`. The upstream source identity and runtime binary identity
are separately recorded; this does not reproduce the Debian package build.

Filesystems, partitions, discard, physical DMA authority, interrupts, SMP,
hotplug, resize, timeout/reset recovery and default-boot integration remain
separate obligations. Full Linux acceptance remains **HOLD**.
