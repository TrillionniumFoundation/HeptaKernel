# Owned iovec: selected pinned Linux reference controls

**PASS for 57 authored controls on each of three executions:** the host Linux
6.18.64, and the pinned Linux 7.3.4 image on QEMU PC and Q35. The two pinned
kernel boots account for 114 `readv`/`writev` probe calls; the separate host run
accounts for 57. Setup and observation syscalls are excluded from these counts.

This checkpoint qualifies selected Linux reference observations for the owned
iovec implementation. It executes no HIA code and no HeptaKernel image.
`runtime_qualified` remains `false` and full Linux acceptance remains **HOLD**.
The implementation's native and guest receipts must be assessed separately.

## Results relevant to the implementation

| Control | Observed result on all three executions |
| --- | --- |
| Raw `iovcnt = 2^32 + 1` | One vector is used; the selected two-byte request returns 2. |
| 1,024 entries, including an unaligned table crossing five pages and a read-only table | The complete table is imported and the selected bytes transfer. |
| A negative length in fully readable row 767 followed by an inaccessible later table page | `-EINVAL` is returned before the later table fault. |
| Invalid final payload range or an inaccessible late table page | `-EFAULT` is returned before any payload transfer. |
| `readv` first writes over the final vector's table slot | The final vector still uses its imported address and length. Complete table and payload bytes match the independent expectation. |
| Invalid FD or wrong mode with inaccessible tables and counts 1,024, `2^32 + 1,024`, or 1,025 | `-EBADF` wins before count and table checks. |
| One vector with length `2^63 - 1` and three accessible bytes before a guard page | Length is capped before the address-range check; the probe returns the three-byte prefix. |
| Multiple vectors with that original enormous length, including a later vector after the total cap | The original range check returns `-EFAULT` before payload transfer. |
| Multiple vectors whose total exceeds `MAX_RW_COUNT` | The total is capped; the selected first-segment fault returns the three-byte prefix. |
| Shmem `writev`, initial size 8, cursor 64, and a zero-prefix payload fault | Return `-EFAULT`, file size 64, cursor 64; the sparse extension bytes are zero. |
| The same sparse position with three bytes before a later fault | Return 3, file size 67, cursor 67. |
| Zero-length sparse write and zero-length append | File size and cursor remain unchanged. |
| Partial append, read-only payload, zero-length guard segments, and EOF with a late table fault | Return values, cursor, complete file contents, and controlled memory match the authored controls. |

The fixture uses a memfd whose filesystem type is checked as shmem
(`0x01021994`). Sparse-file observations in this checkpoint are scoped to that
filesystem and the selected cases.

## Evidence and independence

The freestanding raw-syscall collector is
[tests/linux_reference/owned_iovec_init.c](../../tests/linux_reference/owned_iovec_init.c).
The same static executable runs as a host process and as PID 1 in both pinned
kernel guests. It receives only operation inputs and has no expected results.
The input serializer and initramfs include no expected return values or output
bytes. The Python driver keeps the authored expectations outside the guest and
checks each observation afterward.

Every probe records the result, cursor, file size, complete file contents,
all 24,576 bytes of its controlled vector-table mapping, and all 12,288 bytes of
its controlled payload mapping. Across 171 probes, **6,303,744 table and payload
bytes** were compared, in addition to file contents and scalar observations.
The three raw streams are byte-identical after the 446-byte format/kernel
identity prefix. The complete raw streams, serial output, inputs, expected
controls, compiled fixture, initramfs, source snapshots, commands and reports
are retained in the archive. No stream has been replaced with its hash alone.

The driver freezes source, tools, kernel, configuration, collector and input
identities before the probes and rereads them afterward. All 57 controls pass
on all three executions. A source or observation failure prevents publication
of a qualified result.

## Exact reference identity

- Linux source commit: `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, release 7.3.4.
- Kernel image: 1,889,280 bytes; SHA-256
  `52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`.
- Configuration SHA-256:
  `b5167a1cdc58ca93a1bb107249bb594a03c92f437e3dbea685945e29766c15a8`.
- The pinned source excerpts and their identities are retained in
  [tests/linux_reference/preadv_locked](../../tests/linux_reference/preadv_locked).
  In particular, `lib/iov_iter.c` imports each length before its base address,
  checks signed length before proceeding to the next row, and accepts an
  unsigned count. The runtime controls above independently confirm the
  selected error-order and low-32-bit behavior.
- The kernel is reused from
  [validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz](../pinned-linux-shmem-reference-20261210/kernel-build.tar.xz),
  Git blob `b1a500d98396bc0ca04055c5284c32faa68cc2bc`, archive SHA-256
  `6090a23d5659bef005eaac30489f46fc91bd9f25ed196ab94635cd8f0749bec3`.
  The new evidence archive contains its configuration and build report but
  does not duplicate the kernel image.
- QEMU 10.0.13 binary SHA-256:
  `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.

The host release 6.18.64 remains separately labeled. It does not substitute for
the two executions of the pinned 7.3.4 kernel.

## Archive and reproduction

`originals.tar.xz` contains 29 files totaling 9,891,387 uncompressed bytes.
Its compressed size is 84,376 bytes and its SHA-256 is
`ca66da863f47a1955eb53b81790e338a17a61d2f3fd530e3e82b9142847ded82`.
Every member was read back against `original-file-index.json.gz`. The index is
1,495 bytes with SHA-256
`8e652f41ee61c8345a63f8e16ff55acd10c13352f2aaa65a2544db416ee99791`.

Check the committed receipt without a VM or the original temporary paths:

```sh
python3 -B validation/owned-iovec-linux-reference/verify.py --repository .
```

Run a fresh campaign with the locked kernel build and the recorded QEMU binary:

```sh
python3 -B tests/linux_owned_iovec_reference.py \
  --repository . \
  --kernel-build /path/to/pinned-linux-reference \
  --qemu /path/to/run-qemu \
  --qemu-binary /path/to/qemu-system-x86_64 \
  --output /path/to/new-empty-output
```

The kernel directory must contain `bzImage`, `config`, and
`reference-build-report.json`. The output directory must not already exist.
The driver records exact commands and executable identities in its report.
