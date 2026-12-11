# Native HIA legacy virtio block I/O

This component implements a bounded x86-64 legacy PCI virtio-blk driver in a complete HIA translation unit, `src/x86_virtio_blk_legacy.hepta`. The unchanged `kernel-tlb.v1` native compiler emits its machine code. Assembly provides the Multiboot/long-mode fixture and independent observations; it does not perform the block request protocol on the driver's behalf.

The initial contract is one BSP with interrupts disabled, one exclusive caller, one resident queue and one outstanding 512-byte request. It is a qualification fixture separate from the default allocator bootstrap. The driver does not yet integrate a filesystem, page cache, process-owned VFS or a general device allocator.

## Interface and memory ownership

The six-word SysV entry is `f0(op, ctx, ctx_bytes, dma, dma_bytes, sector) -> u64`. The machine-readable context layout, phase transitions and return codes are in `compatibility/x86-virtio-blk-legacy-abi.json`.

| Operation | Number | Successful result | Caller condition |
| --- | --- | --- | --- |
| Initialize | `0` | `0` | Zero context; `sector=0` |
| Submit read | `1` | `0` | Idle driver; one in-capacity sector |
| Submit write | `2` | `0` | Idle driver; complete 512-byte payload prepared |
| Poll completion | `3` | `0` pending, `1` completed | Pending request; `sector=0` |

Errors are full-u64 encodings of negative errno values. After initialization the context is private driver state: callers may observe it but must not modify its device identity, resource bindings or counters. The public entry validates the fixed roots and required phases; it does not authenticate a caller-forged context as a capability.

The caller reserves a 256-byte context at physical `0x500000` and a separate 36-KiB DMA region at `0x400000`. These are stable, identity-mapped, mutually exclusive resident resources. The fixture's link assertions keep its code, stack and observation storage below `0x300000`. These physical ownership conditions are explicit caller preconditions; the raw-address kernel compiler does not formally prove DMA authority.

| DMA offset | Purpose |
| --- | --- |
| `0x0000` | 1,024 16-byte split-ring descriptors |
| `0x4000` | Available-ring flags, index and 1,024 heads |
| `0x5000` | Used-ring flags, index and 1,024 completion entries |
| `0x8000` | 16-byte request header |
| `0x8200` | One 512-byte data buffer |
| `0x8400` | Status byte in a privately reserved padded word |

Descriptor chain `0 -> 1 -> 2` describes the header, data and status. Only the device may write the active used ring. The caller may transform the payload between completed requests; it cannot reuse or modify an in-flight request. All available-ring heads are initialized before activation, and the single request reuses head zero after completion.

## Legacy PCI protocol

The HIA driver performs bounded bus-zero PCI discovery and admits one supported writable legacy device with an assigned I/O BAR. It restores the caller's CF8 selection, uses a 16-bit PCI command write to preserve the adjacent status register, and checks the relevant port interval. A bounded capability walk establishes the admitted configuration layout.

Initialization resets the device, observes the reset, acknowledges the device and driver, negotiates no optional features, admits the stable capacity and queue size, initializes queue memory, publishes its page frame number and then sets `DRIVER_OK`. This legacy interface has no `FEATURES_OK` step. Queue size 1,024 is provided by the device; the legacy queue-size register is not writable negotiation state.

For each request, HIA prepares the header and descriptor chain, records outstanding ownership, orders memory before available-index publication, orders memory again before the queue notification, and polls the next used index. It checks the completed head and device status before releasing ownership. The legacy used length is retained as a diagnostic, rather than used as an exact transfer-length acceptance condition.

## Independent ordinary workload

One guest image is compiled before the host creates either board's disk data. Each board receives its own fresh 65,536-byte raw scratch disk. Host-only retained initial bytes determine the expected results; disk contents are not embedded in the guest executable.

Each PC/Q35 run performs six triplets: read a source sector, transform its 512 bytes with the recorded nonzero XOR mask and write a destination sector, then read that destination again. Source sectors are `5, 9, 17, 31, 47, 63`; destinations are `80, 81, 82, 80, 81, 82`. This gives 12 reads and six writes per board, including repeated writes to the same sectors and 17 reuses of the completed descriptor chain. It exercises neither a 1,024-position ring wrap nor a 16-bit index rollover.

The independent host observer checks every read payload, request completion, complete context and DMA snapshot, final file size and every final disk byte. Comparing the entire disk also checks that unrelated sectors retain their original contents. Poll calls and completed block requests are reported separately.

Device-owned `used.flags` and `used[*].len`, and the driver's acknowledged `last_isr`, are retained diagnostics with bounded structural checks. Their observed values are carried into the complete snapshot comparison; they are not all independently predetermined bytes. In particular, a legacy used length is never the driver's completion acceptance condition.

Compilation evidence includes two identical native compilations with an empty `PATH`, unchanged machine-code text after symbol renaming, loaded-text binding in the ELF64 and ELF32 images, and reread source, tool and artifact hashes. A guest timeout is a failure. A build-only invocation cannot receive guest execution credit.

```sh
make test-native-virtio-blk-legacy \
  HEPTA_KERNEL_COMPILER_DIR=.toolchain/kernel-compiler-r2 \
  QEMU=.toolchain/bin/qemu-system-x86_64 \
  QEMU_BINARY=.toolchain/qemu-root/usr/bin/qemu-system-x86_64 \
  NATIVE_VIRTIO_BLK_LEGACY_OUTPUT=build/native-virtio-blk-legacy
```

The dedicated `native-virtio-blk-legacy.yml` workflow reproduces the unchanged pinned kernel compiler and uses the byte-identified Debian QEMU 10.0.13 package. Its device is `virtio-blk-pci-transitional` with one queue, queue size 1,024 and zero MSI-X vectors, placed on the root bus for each board. The driver still reads and validates actual device state.

## Qualified local result

The final local campaign passes both PC and Q35 with the same frozen ELF32 image, SHA-256 `edf87c292342d29c7f5619b1937cfb62dfd42f0987b74d58f87a6467cfa03a41`. Its unchanged HIA compiler emits the native object `314c2f3e3a4eab802481aeb6ec1028897243bd241d880db93d9775056511405a` twice identically. The complete source is `2b12ec4b4ebb9d3108895c20d1bfe89caeb4490ab63dd8a264c8bf6861593812`.

| Observation | PC | Q35 | Total |
| --- | ---: | ---: | ---: |
| Successful guest executions | 1 | 1 | 2 |
| Completed requests | 18 | 18 | 36 |
| Reads / writes | 12 / 6 | 12 / 6 | 24 / 12 |
| Observed native calls and matching returns | 1,438 | 1,636 | 3,074 |
| Complete read payload bytes compared | 6,144 | 6,144 | 12,288 |
| Complete final disk bytes compared | 65,536 | 65,536 | 131,072 |
| Unwritten sectors preserved | 125 | 125 | 250 |

Native-call totals include initialization, submission and variable polling; they do not count as extra block requests. Each run retains 19 complete records and 17 reuses of the completed fixed descriptor chain. No ring-position wrap or 16-bit index rollover is claimed. Both guests finish through the normal debug-exit process path with status 33.

The [retained evidence capsule](../validation/native-virtio-blk-legacy-20261210/README.md) contains the authoritative final report, all 53 report-manifest artifacts, original build-only results and both failed initialization attempts. Root review rereads all source inputs, tools and archived bytes and independently recomputes the complete final disks from retained initial bytes. This is local qualification; a separate remote CI run is required to establish remote reproduction.

## First remote reproduction and archive gap

The [first dedicated remote CI run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48721254709)
at commit `69ec6ff1f1e1761d031cc8bf4132737c83f4bb0b` also passed both ordinary
guests with 36 completed requests and the identical native object. Root verified
all 11 source identities against that exact Git commit and independently
recomputed both remote final disks. Its first uploaded artifact omitted the
hidden `inputs/.github/workflows/native-virtio-blk-legacy.yml` source copy:
52 of 53 declared artifacts are present. The [original remote evidence](../validation/native-virtio-legacy-ci-20261211/README.md)
retains that transport gap explicitly. The legacy and FLUSH workflows now enable
hidden files within their three explicit evidence directories; a fresh remote
artifact must verify the corrected transport. The first run is not described
as a complete archive or an all-workflows success.

## Retained initialization failures

The first PC attempt failed during initialization without completing a request. Its historical aggregate counter recorded zero guest executions despite the actual process launch; the evidence summary distinguishes that failed launch from successful execution credit. A second ordinary attempt added passive observation and recorded full-u64 `-ENODEV`, queue size 1,024, PFN zero and the driver's FAILED status. Register, stack and CF8 checks remained intact and the disk stayed unchanged. Both original failures are retained without successful runtime credit.

The queue geometry correction follows [the pinned QEMU allocator](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/hw/virtio/virtio.c), blob `b2ac868a4b97ef78c68122c46821409dbc3ae1f6`: it assigns `VIRTQUEUE_MAX_SIZE` regardless of a smaller requested size. The [matching definition](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/include/hw/virtio/virtio.h), blob `d6c9fdf0e0ce6ed84f921dcc83dda0c47c72a855`, is 1,024. The driver keeps an exact size guard and reserves the entire queue layout. The emulator remains unchanged.

## Remaining scope

This contract does not establish crash durability, flush ordering, power-loss recovery, concurrent callers, SMP, interrupt delivery, reset recovery, arbitrary DMA allocation, IOMMU operation, hotplug or resize. Modern virtio, packed rings, indirect descriptors, multiple queues, general scatter/gather, filesystems and default-boot integration remain separate work. Success for this ordinary fixture does not close a full Linux source-family or whole-system obligation.

## Primary protocol references

- [OASIS VIRTIO 1.2](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html), legacy split-ring layout, PCI transport, block device initialization and legacy device operation, especially the used-length advisory in section 5.2.6.3.
- [QEMU block driver at the v10.0.13 source commit](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/hw/block/virtio-blk.c).
- [QEMU PCI transport at the same commit](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/hw/virtio/virtio-pci.c).
- The repository's pinned Linux source has the corresponding `include/uapi/linux/virtio_blk.h`, `virtio_ring.h` and `virtio_pci.h` structures. The Linux source identity is fixed by `compatibility/linux-source-lock.json`.

The 16-byte request-header size follows its 32-bit type, 32-bit reserved/ioprio and 64-bit sector fields. The exact pinned Linux header has Git blob `3744e4da1b2a7d1121b6873a3839ed962fa4898f` and SHA-256 `7e88a28877924acafb50ddcb964edfa7be76baaa13d0a078ef667aca1e93a74a`. At the pinned QEMU commit, `include/standard-headers/linux/virtio_blk.h` has blob `d7be3cf5e42f321afee34602c42aaf1b74b26a76`, and `hw/block/virtio-blk.c` consumes `sizeof(req->out)`. OASIS section 5.2.6.4 contains an apparent eight-byte prose inconsistency; it does not change these field widths or the implemented 16-byte header.
