# arm actual host header export attempt

Status: **PASS_ACTUAL_EXPORT_AND_INDEPENDENT_CLEAN_REPLAY**. Exact commands and exit codes are in
[report.json](report.json). The recorded upstream `headers_install ARCH=arm`
interface runs only host build tools and header generators, without executing
a kernel or selecting a kernel configuration.

- Installed headers: **993**, totaling **7,229,223 bytes**.
- Inputs: 973 tracked headers and 20 generated headers.
- Generated kinds: ASM_GENERIC_WRAPPER=17, SYSCALL_HEADER_FROM_TRACKED_TABLE=2, TOPLEVEL_VERSION_HEADER=1.
- Installed-set SHA-256: `4927d43e6bd4aaa9831a8b6982a20e31a2517cbceb3bf9286666db3f60103357`.

Tracked headers in the used roots that this actual run did not export: `include/uapi/linux/a.out.h`, `include/uapi/linux/kvm.h`.

Primary and clean replay installed sets, bytes and modes agree under the
independent find-based replay enumerator. Every primary export has its
executed sanitizer input. Generated inputs bind their original command,
make-log witnesses and pinned input identities.

Original compressed archive: **2,025,872 bytes**, SHA-256
`cd30ee35663f11cf5ea19a1f2f5fc888a8fbf919f7ec154b0444b10631d88237`. Lossless capsule: **794,252 bytes**, SHA-256
`0b4f9148a0e85e29b2c1990aa76c9ec3a04253e9b1288e6b50692eed0f5fe9a8`. The capsule was read back to reconstruct the
exact compressed original in the same execution. Actual work and evidence
trees include host binaries, both available build/install roots, all command
output, generated headers, provenance, and exact source references.

From the repository root:

```sh
python3 -I -B tools/linux_headers_capsule.py restore \
  --capsule validation/linux-uapi-exports-20261207/capsule-storage/arm-capsule.tar.xz \
  --base arm64=validation/linux-uapi-exports-20261207/capsule-storage/arm64-capsule.tar.xz \
  --base arm64-symlink-inputs=validation/linux-uapi-exports-20261207/capsule-storage/arm64-symlink-inputs-capsule.tar.xz \
  --base inputs=validation/linux-uapi-exports-20261207/capsule-storage/input-and-host-tests.tar.xz \
  --base source_update=validation/linux-uapi-exports-20261207/capsule-storage/source-symlink-update.tar.xz \
  --base x86=validation/linux-uapi-exports-20261207/x86/original-evidence.tar.xz \
  --output /tmp/arm-original.tar.xz
```

This member does not establish ABI layouts, ioctl/compat semantics, every
configuration, target execution or Linux implementation completeness. 17 fixed
architecture labels still lack a passing export/replay result at this checkpoint.
