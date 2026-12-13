# Owned positional iovec: selected Linux reference controls

**PASS for 139 authored controls per execution:** 67 raw `preadv` calls
(x86-64 syscall 295) and 72 raw `pwritev` calls (296). The same collector ran
on the host Linux 6.18.64 and on the pinned Linux 7.3.4 image under QEMU PC
and Q35. The two pinned boots account for **278 target probe calls**; the
separately labeled host execution accounts for **139 host probe calls**.
Setup and observation syscalls are excluded from these counts.

This is Linux reference evidence for selected positional I/O semantics. It
executes no HIA code or HeptaKernel image. `runtime_qualified` remains `false`,
and full Linux acceptance remains **HOLD**. The owned positional caller's
native and HeptaKernel guest receipts are separate qualifications. The
existing sequential-vector reference files are unchanged.

## Observed behavior

All results in this table were observed on each of the three executions.
Every selected operation preserved the shared file cursor, including successful
reads and writes, append operations, short transfers, and errors.

| Control | Observed result |
| --- | --- |
| Negative full-width R10: `-1`, `-2^63`, and `-2^32 + 1` | `-EINVAL` precedes invalid FD, wrong mode, unreadable table, oversized count, and zero-count handling. The last value has positive low 32 bits. |
| R10 `2^32 + 1` and `2^31` on a short file | `preadv` returns EOF; neither truncation to low 32 bits nor signed 32-bit interpretation occurs. |
| R8 set to `UINT64_MAX` or its sign bit | The selected calls use the full R10 offset and ignore R8, as required by this x86-64 syscall ABI. |
| High FD bits and raw count `2^32 + 1` | FD/count low 32 bits determine the operation; the selected requests transfer their expected bytes. |
| Raw count `2^32`, with an unreadable table | A valid readable/writable FD returns zero without accessing the table. Negative R10 still takes precedence. |
| Bad FD or wrong mode with zero, 1,024, `2^32 + 1,024`, or 1,025 vectors | `-EBADF` precedes count and table checks. |
| Valid FD with count 1,025, `2^31`, or `UINT64_MAX` | `-EINVAL` precedes the table fault. |
| Complete 1,024-entry import, unaligned table crossing five pages, and read-only table | Expected bytes transfer after the complete descriptor import. |
| Negative length in readable row 767 before a later inaccessible table page | `-EINVAL` precedes the later table fault. Negative lengths are also checked before the second pass over payload address ranges. |
| Invalid final payload range or late table fault | No payload bytes transfer. Full controlled memory and file contents retain their expected state. |
| `preadv` overwrites the final descriptor's table slot | The last descriptor still uses its imported address and length. |
| Single vector of length `2^63 - 1` | The length is capped before its payload range check. A guarded payload returns the selected three-byte prefix. |
| Multiple vectors with the same enormous original length | The original range is checked before total capping and yields `-EFAULT`. Later ranges remain checked after the logical total reaches its cap. |
| Original offset plus complete capped logical total exceeds `SIGNED_MAX` | `-EINVAL` precedes payload access and the resident-size bound, even if the first accessible prefix is small. |
| Zero total with positive R10 `SIGNED_MAX` | Zero is returned; the positive offset-plus-total check is skipped. |
| `pwritev` with `O_APPEND` | The original explicit offset plus logical total is validated first. Successful output then starts at inode EOF; shared cursor stays unchanged. High positive offsets do not cause a huge file in these append controls. |
| `preadv` on an append descriptor | It reads from its explicit offset. Append does not replace the read offset with EOF. |
| Shmem size 8, R10 64, shared cursor 2, first payload byte inaccessible | `pwritev` returns `-EFAULT`, file size becomes 64, the gap is zero, and shared cursor remains 2. |
| The same sparse position with three bytes before a later fault | Return 3, size 67, and shared cursor 2. |
| Zero-length sparse write, zero-length append, append first-byte fault, partial segment faults, read-only payloads, and EOF | Full file bytes, controlled memory, result, size, and cursor match the authored controls. |

### Explicit capacity distinction

One control is labeled `linux-only-outside-resident-profile`: starting from an
8-byte shmem file, a three-byte `pwritev` at offset 4,096 succeeds on Linux,
produces a 4,099-byte file with a zero-filled gap, and preserves the shared
cursor. HeptaKernel's current resident file profile has a 4 KiB capacity and
may return `-ENOSPC` for that offset. This control records the policy boundary;
it is **not a required HIA equivalence result**. The campaign does not claim
arbitrary-size write parity. No observed file exceeds the collector's 8 KiB
full-file observation buffer.

The collector uses memfd files and checks their filesystem magic as shmem
(`0x01021994`). Sparse-write results are scoped to that filesystem and these
controls. This campaign covers syscall 295/296, not the different positional
I/O v2 entry points.

## Independence and full observations

The freestanding raw collector is
[tests/linux_reference/owned_positional_iovec_init.c](../../tests/linux_reference/owned_positional_iovec_init.c).
The same static executable runs as a host process and as PID 1 in both guests.
It receives operation inputs only: syscall number, FD class, table mapping,
count, shared cursor, seed-file size, flags, protection controls, raw R10/R8,
FD high bits, and descriptor rows. It receives no expected result or output
bytes. The Python driver holds the authored expectations outside the guest.

Each probe records the syscall result, raw positional arguments, shared cursor,
file size, complete file contents, the complete 24,576-byte table mapping,
and the complete 12,288-byte payload mapping. Across 417 probes,
**15,372,288 table and payload bytes** were compared, in addition to all file
bytes and scalar observations. The raw streams match byte-for-byte after their
446-byte format and kernel-identity prefix.

The driver freezes 14 source inputs, tool identities, kernel/configuration/build
report, collector executable, input data, authored controls, and initramfs
before the probes, then rereads their identities afterward. The 14 source
inputs include the driver and collector, the kernel lock, two upstream source
identities, and all nine files covered by those identities. Both the runner
and portable verifier refuse Python execution with assertions disabled.

## Exact pinned reference

- Source commit: `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, release 7.3.4.
- Kernel image: 1,889,280 bytes, SHA-256
  `52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`.
- Configuration SHA-256:
  `b5167a1cdc58ca93a1bb107249bb594a03c92f437e3dbea685945e29766c15a8`.
- The image is reused from
  [validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz](../pinned-linux-shmem-reference-20261210/kernel-build.tar.xz),
  Git blob `b1a500d98396bc0ca04055c5284c32faa68cc2bc`, archive SHA-256
  `6090a23d5659bef005eaac30489f46fc91bd9f25ed196ab94635cd8f0749bec3`.
  Its configuration and build report are retained here; the kernel itself is
  not duplicated.
- QEMU 10.0.13 binary SHA-256:
  `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
- Pinned excerpts in `tests/linux_reference/preadv_locked` bind the x86-64
  syscall entry, `pos_from_hilo`, negative-offset admission, import order,
  logical total, and offset checks. `preadv2_locked` retains the same commit's
  shared shmem and filemap sources used for the append and sparse-write audit;
  its directory name does not expand this campaign's syscall scope.

The host release 6.18.64 is a separate observation. It does not replace the
two executions of the pinned 7.3.4 image.

## Evidence and reproduction

`originals.tar.xz` contains **37 files, 22,188,561 uncompressed bytes**: complete
raw streams, serial logs, command outputs, sources, inputs, authored controls,
collector executable, initramfs, configuration, build report, and original run
report. Its compressed size is 211,468 bytes, SHA-256
`79eb86207d17efba7c25d012333c90d59ae70f64bccbc96a424dcefd3a570e65`.
The 1,988-byte index has SHA-256
`b51d7e73ac943995695f2144edfcc87b63369bd174440a8fe9e9e25622cb6750`.

The portable readback checks every archive member, source binding, raw record,
input record, and initramfs member. It independently reconstructs expected
complete table/payload/file bytes from the authored controls and compares them
with the raw observations. It executes no archived code and needs neither a VM
nor the original temporary paths:

```sh
python3 -B validation/owned-positional-iovec-linux-reference/verify.py --repository .
```

Run a new campaign using the locked kernel and recorded QEMU binary:

```sh
python3 -B tests/linux_owned_positional_iovec_reference.py \
  --repository . \
  --kernel-build /path/to/pinned-linux-reference \
  --qemu /path/to/run-qemu \
  --qemu-binary /path/to/qemu-system-x86_64 \
  --output /path/to/new-empty-output
```

The kernel directory contains `bzImage`, `config`, and
`reference-build-report.json`; the output directory must not already exist.
Exact commands and executable identities are recorded in the original report.
