# Private restoration of the retained QEMU test runtime

The disk-init qualification scripts retain the QEMU 10.0.13 binary identity
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The available Ubuntu QEMU 10.2.1 failed that original preflight.
`tools/restore_qemu_10_0_13.py` restores the exact Debian executable, matching
package modules, SeaBIOS firmware and four private library packages without
changing a host package installation.

## Reproduction

Choose a fresh output directory. Python 3, dpkg-deb, ldd and the remaining
compatible system shared libraries must be available.

```sh
python3 -I -S -B tools/restore_qemu_10_0_13.py \
  --output "$TASK/qemu-10.0.13"
python3 -I -S -B tools/restore_qemu_10_0_13.py \
  --verify-only "$TASK/qemu-10.0.13"
```

Optional `--package-cache /absolute/deb-directory` reuses packages after their
exact sizes and SHA-256 values are checked. Missing packages come from the
official Debian HTTPS mirror. Every extraction uses the recorded dpkg-deb
executable. An existing destination is rejected.

Pass the two explicit identities to the unchanged production runner:

```sh
python3 -B tools/run_disk_init_anon_config_runtime_v1.py \
  --build-report "$TASK/runtime102/report.json" \
  --qemu "$TASK/qemu-10.0.13/qemu-system-x86_64" \
  --qemu-binary "$TASK/qemu-10.0.13/root/usr/bin/qemu-system-x86_64" \
  --suite all --output "$TASK/runtime102-execution"
```

The launcher supplies a private library search path, module directory and
firmware directory. It forwards every supplied argument to the pinned binary,
including `--version`. The retained test pin and source validators are unchanged.

## Recorded validation

Restoration and separate CLI readback passed. Readback checked 424 private
payload entries and 49 shared-library identities. A byte comparison matched
all 363 regular package files (100,068,311 bytes), all 42 resolved firmware
files and the launcher prepared for the new production campaign.

The report records host-provided shared libraries by exact file identity.
Scope is a private x86 PC/Q35 `-nodefaults` test environment. Kernel execution
results belong to the separate production campaign; restoration performs zero
guest executions. Complete reports, acquisition attempts and byte comparisons
are under `validation/private-qemu-10-0-13-20261228/`. Debian package payloads
are restored by the tool and retained in its private cache.

## Package sources

The QEMU and SeaBIOS versions match the existing
`.github/workflows/native-virtio-blk-legacy.yml` package selection. Sizes and
SHA-256 values came from Debian's download pages:

- https://packages.debian.org/trixie/amd64/qemu-system-x86/download
- https://packages.debian.org/trixie/amd64/qemu-system-common/download
- https://packages.debian.org/trixie/all/qemu-system-data/download
- https://packages.debian.org/trixie/all/seabios/download
- https://packages.debian.org/trixie/amd64/libcapstone5/download
- https://packages.debian.org/trixie/amd64/libjpeg62-turbo/download
- https://packages.debian.org/trixie/amd64/libvdeplug2t64/download
- https://packages.debian.org/trixie/amd64/libexecs1/download
