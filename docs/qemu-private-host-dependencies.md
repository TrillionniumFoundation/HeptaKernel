# Restore the qualified QEMU on a minimal Debian host

The private QEMU 10.0.13 restoration now accepts `--with-host-dependencies`.
This profile adds seven explicitly pinned Debian packages to the private
directory so hosts missing persistent-memory, FDT, SLIRP, AIO and io_uring
libraries can run the existing emulator. The PMEM dependencies include the
NDCTL and DAXCTL libraries. System packages are not installed or replaced.

```sh
python3 -I -S -B tools/restore_qemu_10_0_13.py \
  --with-host-dependencies --output /tmp/heptakernel-qemu

python3 -I -S -B tools/restore_qemu_10_0_13.py \
  --verify-only /tmp/heptakernel-qemu
```

The original eight-package profile remains the default. Older reports without
the new selection field continue to verify against that profile. The extended
profile records its selection, all downloaded package identities, extracted
payloads, dependency resolution and exact executable version. Verification
uses the selection saved in the report.

The added package names, sizes and SHA-256 values come from the
[official Debian trixie AMD64 package index](https://deb.debian.org/debian/dists/trixie/main/binary-amd64/Packages.xz).
The retrieved index was 9,679,304 bytes with SHA-256
`be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412`.
Every downloaded package is checked against its individual pinned size and
digest before extraction. The runtime QEMU binary retains the existing
SHA-256 `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.

This closes the missing-library restoration failure observed on the current
minimal host. Kernel image construction, guest behavior and Linux acceptance
are validated by their separate build and execution campaigns.

The [recorded restoration](../validation/qemu-private-host-dependencies-20261229-2f3b/report.json)
and [independent readback](../validation/qemu-private-host-dependencies-20261229-2f3b/readback.json)
both passed: 15 packages, 470 private payload entries and 50 resolved shared
libraries were checked. The original failed eight-package attempt is retained
beside the successful records. No guest executions are credited by restoration.
