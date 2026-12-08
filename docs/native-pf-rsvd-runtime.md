# Separate QEMU runtime for architecture-conforming reserved-page faults

The `qemu-10.0.13-heptakernel-pf-rsvd-p.v1` profile repairs the emulator error
identified by the PFE02 page walk. It is an external test-runtime profile, with
its own source, patch, build and executable identities. The original QEMU pin,
the original EC12 architectural failures, all HIA compiler locks, and the normal
`test-native-pf-user` target remain unchanged.

The runtime change is one assignment in `mmu_translate`:

```c
error_code = PG_ERROR_RSVD_MASK | PG_ERROR_P_MASK;
```

The original assignment supplied RSVD alone. A user data load then gained U,
producing 12. Adding P gives the original Intel architectural oracle, 13.
The native HIA capture, `pre-error-allowed` guard, demand-zero callback and return
source are unchanged. Both reserved errors are refused by that native guard;
the repair concerns the hardware error code delivered to it.

## Source and paired-build boundary

`compatibility/qemu-pf-rsvd-toolchain-lock.json` pins the exact Debian
`1:10.0.13+ds-0+deb13u1` source archives, original and corrected C file hashes,
the runtime patch, configure options, and the two qualified ELF hashes.
The original C source matches the official QEMU v10.0.13 commit
`98f88efe8f07067667b8d9b1a5ce9551d34036c1`.

The bootstrap builds an unpatched counterpart first. It then applies the one-line
runtime patch and rebuilds using the same directory, configuration, compiler,
libraries and source tree. The source manifest must show exactly that one C-file
change between the counterparts. Build logs retain the actual rebuilt
translation unit and link command. A second complete build in a different fresh
directory checks both ELF hashes against the same lock.

Debian removes bundled EDK2 binaries from its `+ds` source archive. The bootstrap
applies Debian's own `skip-unpack-edk2-blobs.patch` before **both** builds, disables
firmware installation, and uses the explicitly supplied firmware directory.
That common build preparation does not alter page-fault or CPU source. The
bootstrap records compiler/tool hashes, environment selections, configure/build
commands, all source-file identities, firmware and runtime-library identities.
It does not install into the host or replace an existing runtime.

The qualified programs are external QEMU test tools, not HIA kernel code.
The lock does not make a formal proof of QEMU or its host compiler, and it does
not qualify unrelated devices, other CPU modes, KVM, or physical hardware.

## Independent acceptance

`tests/test_x86_pf_rsvd_runtime.py` reuses the original PFE02 builders and complete
frame/state/page-walk checker. It does not substitute a model for guest execution.
The full separate campaign requires:

- Two same-build unpatched PC/Q35 controls. The original error-13 checker must
  reject them, and the recorded actual error must be exactly 12. They remain
  architecture failures and receive no qualified reserved-fault credit.
- Two corrected-runtime PC/Q35 reserved-PTE cases. The unchanged error-13 checker
  must pass, including the exact guard RIP, CPU trace, raw frame, page walk,
  unchanged live tables and physical contents, and zero callback publications.
- The original 30 normal/refusal cases on the corrected runtime.
- The original 16 compiled-defect cases, each rejected by the unchanged observer
  and tied to its precise defect observation.

That is 50 guest runs: 32 required corrected-runtime passes, 16 compiled defects
and two unpatched-runtime controls. The original pinned emulator, both new
executables, all HIA compiler inputs and all source files are reread at the end.
A `--reserved-only` development run is explicitly filtered and cannot establish
the complete component campaign. Full Linux acceptance remains `HOLD`.

The guest artifacts, source snapshots, complete campaign results and selected
build records are retained under `validation/native-pf-rsvd-runtime-20261207/`.
The archive includes every guest output, both full configure/build logs, tool
identities, source manifests, and runtime hashes. It excludes external QEMU
executables, source archives, host libraries, firmware and intermediate build
objects. Those are reproducible external inputs; their URLs, hashes and build
records identify them, without claiming that this archive contains them. The
separate CI artifact follows the same external-runtime distribution boundary.
Historical PFE01 and PFE02 failures
remain in their original evidence directories; a corrected-runtime success is
not assigned to either old runtime or old report.

## Reproduction

Use the exact source archives named in the lock, normal native HIA compiler
directories, and a fresh output directory. A Linux x86-64 build needs a C/C++
toolchain, binutils, Python 3.12 or newer, Meson, Ninja, pycotap, GLib/pixman/zlib
development files and the locked firmware packages. Build tools may be supplied
through standard `PATH`, `PYTHONPATH`, `PKG_CONFIG_*` and `LIBRARY_PATH` selections;
the recipe records them. Changes that alter either locked ELF require a new
explicit qualification, rather than silently accepting a new runtime.

The exact source inputs come from the official Debian snapshot:

- [QEMU original source](https://snapshot.debian.org/archive/debian/20261204T015000Z/pool/main/q/qemu/qemu_10.0.13+ds.orig.tar.xz),
  SHA-256 `6a0888e806c2ffc0c5f0733e974f9aea55491950d3c47c98669c8b236dde59ae`.
- [Debian source packaging](https://snapshot.debian.org/archive/debian/20261204T015000Z/pool/main/q/qemu/qemu_10.0.13+ds-0+deb13u1.debian.tar.xz),
  SHA-256 `da73c092f5684c551b0334d675eb16a3dec91e1edea94759cfb1102fa4a0364e`.

`tools/qemu_pf_rsvd_present.patch.LICENSE` gives the patch's upstream LGPL license and
upstream source attribution. No external QEMU executable is distributed by
this change.

```sh
make bootstrap-qemu-pf-rsvd \
  QEMU_PF_SOURCE_ARCHIVE=/absolute/path/qemu_10.0.13+ds.orig.tar.xz \
  QEMU_PF_DEBIAN_ARCHIVE=/absolute/path/qemu_10.0.13+ds-0+deb13u1.debian.tar.xz \
  QEMU_PF_FIRMWARE_DIR=/absolute/path/firmware \
  HEPTA_PF_RSVD_RUNTIME_DIR=build/qemu-pf-rsvd-new

make test-native-pf-rsvd-runtime \
  HEPTA_PF_RSVD_RUNTIME_DIR=build/qemu-pf-rsvd-new \
  QEMU_BINARY=/absolute/path/original-pinned-qemu-system-x86_64 \
  HEPTA_PF_USER_COMPILER_DIR=/absolute/path/pf-user-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/kernel-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/absolute/path/user-frame-compiler \
  HEPTA_PF_USER_UPSTREAM_ROOT=/absolute/path/pinned-Hepta \
  NATIVE_PF_RSVD_OUTPUT=build/pf-rsvd-guest-new
```

The independent CI workflow builds and checks this explicit profile. Its result
is separate from the normal pinned-emulator page-fault workflow and from full
Linux acceptance.
