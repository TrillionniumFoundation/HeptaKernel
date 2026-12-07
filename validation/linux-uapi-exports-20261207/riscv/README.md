# RISC-V actual host header exports

Both primary and separate clean replay ran the pinned upstream `make
headers_install ARCH=riscv` interface with the recorded host environment and
without a kernel configuration or execution. The installed sets, bytes, and
modes match under the independent find-based replay enumerator.

- Installed headers: **999**, totaling **7,266,655 bytes**.
- Inputs: **973 tracked** headers and **26 generated** inputs: 23 asm-generic
  wrappers, two syscall-table headers, and one version header.
- Installed-set SHA-256: `ab3710f0ae537d6277350d88ea3023293b07c0d196b2d259d296fa906ce630aa`.
- Tracked exclusions in used roots: `include/uapi/linux/a.out.h`, `include/uapi/linux/kvm_para.h`.

Every exported header has the original executed sanitizer input; generated
headers retain their command, original make-log witnesses, and fixed Git input
identities. The source manifest is the unchanged corrected 2,780-entry slice.
Actual argv, exit codes, hashes, and precise checks are in `report.json`.

The original archive is **2,037,912 bytes**, SHA-256
`3b0bc8513e57b72f2a401f433d88ad81c373f99a02e7a23d4622dff38079d078`.
Its lossless capsule is **800,836 bytes**, SHA-256
`31eab982893cc2881bc528a77ca63a6365c99431d7b355daae750236b229b88b`.
All original work and evidence trees are preserved, including host binaries,
prepared headers, both installs, commands, metadata, logs, and source references.
Exact compressed original bytes were reconstructed and compared in the same
execution before the durable capsule and receipt were written to preallocated
filesystem blocks. Existing published base archives were reused unchanged.

From the repository root:

```sh
python3 -I -B tools/linux_headers_capsule.py restore \
  --capsule validation/linux-uapi-exports-20261207/capsule-storage/riscv-capsule.tar.xz \
  --base x86=validation/linux-uapi-exports-20261207/x86/original-evidence.tar.xz \
  --base inputs=validation/linux-uapi-exports-20261207/capsule-storage/input-and-host-tests.tar.xz \
  --base source_update=validation/linux-uapi-exports-20261207/capsule-storage/source-symlink-update.tar.xz \
  --base arm64=validation/linux-uapi-exports-20261207/capsule-storage/arm64-capsule.tar.xz \
  --base arm64-symlink-inputs=validation/linux-uapi-exports-20261207/capsule-storage/arm64-symlink-inputs-capsule.tar.xz \
  --output /tmp/riscv-original.tar.xz
```

This qualifies the recorded source export and replay. It does not resolve
structure layout, ioctl/compat semantics, all configurations, target-machine
execution, or Linux implementation coverage. The 18 unrun architecture labels
remain explicit in the matrix; global completion flags and full gates stay open.
