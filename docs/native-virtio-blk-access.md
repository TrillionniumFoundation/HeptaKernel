# Native HIA virtio block access modes

`src/x86_virtio_blk_legacy_access.hepta` admits both writable and read-only
legacy virtio block devices. The original legacy and FLUSH drivers remain
unchanged. This new version keeps the six-word entry and fixed single-request
DMA geometry, with context identity `VBLK0003`.

Initialization negotiates exactly `host_features & 32`: the device's read-only
feature and no optional features. Writable disks therefore retain zero-feature
operation. The native active-device checks require the negotiated value to
match the admitted context and the actual device register. Device reset,
capacity, PCI discovery, queue geometry and publication ordering retain the
original contract.

Read-only media accept read requests. An in-range write on an idle read-only
device returns the full-u64 encoding of `-EROFS` (`-30`) after active-device
validation and before any request preparation, descriptor mutation, available
index update or queue notification. With the admitted stable device, all DMA
bytes and all context fields except `last_result` remain unchanged. The
driver remains idle and subsequent reads continue normally. Existing argument,
phase, range and device checks keep their ordering before that refusal.

## Independent device qualification

One guest image is compiled twice identically and frozen before generating
four different scratch disks. The same image runs on PC and Q35 with each of
two explicitly selected backend modes. Both the QEMU file and raw nodes set
`read-only` to the selected value and disable automatic fallback; the observer
then checks the actual offered and negotiated hardware bits.

Each guest reads a source sector, transforms its full payload, attempts to
write a destination and reads that destination. Six groups include repeated
destination sectors. The assembly observer only supplies ordinary requests,
prepares caller-owned payload bytes and records results; HIA performs PCI
initialization, feature negotiation and the entire device request protocol.

| Ordinary campaign | Read-only pair | Writable pair | Total |
| --- | ---: | ---: | ---: |
| Guest executions | 2 | 2 | 4 |
| Completed reads | 24 | 24 | 48 |
| Completed writes | 0 | 12 | 12 |
| Refused writes, with no queued request | 12 | 0 | 12 |
| Completed device requests | 24 | 36 | 60 |
| Complete read bytes checked | 12,288 | 12,288 | 24,576 |
| Complete final disk bytes checked | 131,072 | 131,072 | 262,144 |

The host derives every expected payload and final disk from its retained
initial bytes. It compares all context and DMA bytes after initialization,
completion and each `EROFS` refusal. Refusal comparisons preserve the preceding
descriptors and queue metadata while accounting for the caller's independently
known payload preparation. Each refusal has no poll call or completion; the
following ordinary read separately verifies continued operation.

As in the original campaign, device-owned used flags and used lengths, and
the acknowledged ISR byte, remain bounded recorded diagnostics. Used length
is not the driver's success condition. Source, compiler, native object,
renamed text, loaded image, tool and retained artifact identities are checked.

```sh
make test-native-virtio-blk-access \
  HEPTA_KERNEL_COMPILER_DIR=.toolchain/kernel-compiler-r2 \
  QEMU=.toolchain/bin/qemu-system-x86_64 \
  QEMU_BINARY=.toolchain/qemu-root/usr/bin/qemu-system-x86_64 \
  NATIVE_VIRTIO_BLK_ACCESS_OUTPUT=build/native-virtio-blk-access
```

The dedicated `native-virtio-blk-access.yml` workflow reproduces the unchanged
compiler and uses the same byte-identified QEMU package as the original block
workflow. Local execution and remote CI reproduction are separate results.

## Scope

This remains one exclusive BSP caller, one resident 512-byte request and a
fixed legacy queue. It does not add FLUSH, reset recovery, disk writeback,
interrupt delivery, modern virtio, a mounted filesystem or general process
ownership. The standalone driver campaign does not itself establish default
boot integration. Full Linux acceptance remains **HOLD**.

The protocol field definition is the existing pinned Linux
`include/uapi/linux/virtio_blk.h` (`VIRTIO_BLK_F_RO`, bit 5), recorded in
`compatibility/linux-source-lock.json` and the new access-mode ABI. The native
implementation preserves the original queue and context geometry; its
machine-readable contract is
`compatibility/x86-virtio-blk-legacy-access-abi.json`.
