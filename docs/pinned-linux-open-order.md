# Actual pinned-Linux open ordering reference

The target baseline is Linux 7.3.4 at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, tree
`d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`.
The earlier native HIA owner correctly implemented this source's allocation
order, while the actual 6.18.64 host returned three older name-first errors.
This reference now executes the exact upstream kernel on both PC and Q35.
It is independent Linux userspace and upstream kernel evidence, not HIA target
implementation or full Linux compatibility qualification.

## Probe and observations

The freestanding static `/init` first requires PID 1, establishes its console,
creates `/alpha` with a 16-byte sentinel and leaves its original open-file
cursor at 2. It sets both RLIMIT_NOFILE values to 72 and verifies that dup fills
every descriptor from 4 through 71. The three console descriptors and original
file descriptor account for the remaining four slots.

Every observed failed open checks the complete sentinel through pread and
checks that the original shared cursor remains at 2. This unchanged-state
observation does not separately fstat the length or read byte 17. Seven openat probes with
O_TRUNC return EMFILE when the table is full: existing path, missing path,
access-mode 3, empty path, null pointer, all-ones pointer and a 4096-byte name.
After closing descriptor 71, empty path returns ENOENT, the two bad pointers
return EFAULT and the overlong name returns ENAMETOOLONG. A final successful
O_TRUNC obtains descriptor 71, leaves the old cursor at 2, starts its own cursor
at 0 and leaves no file data. These are 12 open observations per run.

The Python checker independently enumerates the expected result for every
phase/case, rejects duplicate or missing cases, verifies the unmodified-data
observations and requires the exact successful-truncation record. Each guest
must report Linux 7.3.4, produce exactly one complete JSON result and terminate
normally through isa-debug-exit with exit 33. A timeout, reset or truncated
record is a failure. The launcher deliberately does not pass `-no-shutdown`,
which would pause the tested QEMU shutdown path instead of returning that code.

The source check enumerates all 96,081 pinned tree blobs and verifies the Git
blob identity and executable/symlink mode of every materialized file. The
qualified sparse checkout contains 22,010 files. It rejects unexpected or
modified files and requires fs/open.c and include/linux/file.h. Both this map
and all probe, compiler, QEMU, configuration and kernel-image hashes are
reread after the two runs. The x86-64 raw syscall numbers are checked against
the exact source table. The sparse map does not claim every Linux source was
compiled or every source/ABI inventory requirement was closed.

## Build and run

Use an unchanged checkout of the pinned Linux commit and an output directory
outside that checkout. Copy `tests/linux_reference/mini.config` into the output
directory. The retained build receipt gives every executed command, environment
entry and complete build output. The successful build used GNU GCC 14.2.0 and
GNU make, flex, bison, m4, bc, libelf, zlib, zstd and OpenSSL development headers.
For an ordinary development installation the equivalent command sequence is:

```sh
export KCONFIG_ALLCONFIG=/absolute/output/mini.config
export KBUILD_BUILD_USER=heptakernel-reference
export KBUILD_BUILD_HOST=pinned-linux-reference
export SOURCE_DATE_EPOCH=$(git -C /absolute/linux show -s --format=%ct HEAD)
make -C /absolute/linux O=/absolute/output ARCH=x86_64 allnoconfig
make -C /absolute/linux O=/absolute/output ARCH=x86_64 -j2 bzImage LOCALVERSION=
make test-pinned-linux-open-order \
  LINUX_REFERENCE_ROOT=/absolute/linux \
  LINUX_REFERENCE_BUILD=/absolute/output \
  QEMU=/absolute/qemu-launcher \
  LINUX_REFERENCE_QEMU_BINARY=/absolute/qemu-system-x86_64
```

The observed execution used QEMU 10.0.13, Debian package
`1:10.0.13+ds-0+deb13u1`; the checker requires real executable SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
When a wrapper supplies firmware/library paths, pass the actual executable
separately as shown. The original archive retains the exact configuration,
bzImage, static init ELF, initramfs, both raw guest streams and command receipts.
It also retains the actual local development-tool flags: externally extracted
headers were supplied through `-isystem`, and bison used its matching data root
and explicit m4 path.

Run the test as a separate reference campaign. Neither the C init nor the
upstream kernel is linked into HeptaKernel. The probe's ordinary-host guard
exits 78 before filesystem changes; its intended execution is PID 1 inside the
reference VM. Earlier observations whose original files were lost are not
counted in the retained qualification. Full project acceptance remains HOLD.
