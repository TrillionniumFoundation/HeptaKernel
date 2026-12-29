# Original pinned Linux UAPI header export and target consumption

`tools/linux_uapi_export_evaluated.py` runs the original `make headers_install`
entry point at the existing fixed Linux commit/root tree. It is a distinct
host-side export qualification, not a syscall implementation, Linux runtime
ABI guarantee, kernel build/boot, or HIA implementation. It does not replace
the existing bounded lexical UAPI inventory or ioctl numeric audits.

Restore the pinned Linux source as described in
`linux-kconfig-evaluated-x86.md`, then materialize the exact selected UAPI and
architecture files, including the ARM nonstandard dependency from the
cross-Kconfig checkpoint:

```sh
git -C linux-pinned sparse-checkout add '/arch/arm/Kconfig-nommu' \
  '/include/uapi/' '/include/asm-generic/' '/arch/arm/' \
  '/arch/arm64/' '/arch/riscv/' '/include/linux/const.h'
```

The gate rejects missing or changed original tracked UAPI inputs, verifies the
same immutable root/blob identities as the Kconfig gate, and admits optional
Kbuild files only when present at the pinned source tree. The host tools must
include GNU make/GCC/binutils, rsync and original script dependencies; ARM64,
RISC-V and ARM additionally require their genuine target cross-toolchain
(`linux-kconfig-evaluated-cross.md`). Explicit workspace tool/library paths
are supported and the actual executable/target identities are recorded.

```sh
python3 tools/linux_uapi_export_evaluated.py --source ./linux-pinned \
  --out ./uapi-x86-64-new --arch x86_64
python3 tools/linux_uapi_export_evaluated.py --source ./linux-pinned \
  --out ./uapi-i386-new --arch i386
python3 tools/linux_uapi_export_evaluated.py --source ./linux-pinned \
  --out ./uapi-arm64-new --arch arm64
python3 tools/linux_uapi_export_evaluated.py --source ./linux-pinned \
  --out ./uapi-riscv-new --arch riscv
python3 tools/linux_uapi_export_evaluated.py --source ./linux-pinned \
  --out ./uapi-arm-new --arch arm
```

Each actual Kbuild invocation uses fresh `O=<build>` and
`INSTALL_HDR_PATH=<install>`, correct `ARCH`, target compiler and host GCC.
The original `scripts/headers_install.sh` invocation trace is bijectively
joined with every actual installed header. Every original physical header
input is bound to its pinned Git blob, and each generated header input is
identified by its actual Kbuild-relative source path and raw SHA-256 (not a
fabricated tracked-file OID). Kbuild's `usr/include` export and the final
rsync installation must match on paths and bytes. The original selection
policy can exclude some physical lexical candidate headers; the checkpoint
identifies those observed omissions separately.

A separate clean output and HOME repeat the original export. All installed
files must match byte-for-byte, and the trace source/generated input identities
and output tree hashes must also match. The actual target compiler consumes
only the exported headers (`-nostdinc`, explicit exported include path, no
host libc headers). The source probes `sizeof(__u64)==8`,
`sizeof(struct statx)==256`, `sizeof(struct new_utsname)==390`, and the pinned
architecture `__NR_read` macro. The resulting relocatable ELF header must
have the expected target machine, class and endian; the independent cold
probe object must also match exactly. x86_64 and i386 use real `-m64` and
`-m32` compiler modes, not merely two configuration labels.

This is a deliberately bounded userspace-header compile probe. It tests
original export behavior, not runtime implementation of those constants or
structures, exhaustive compilation of every header, or an entire Linux ABI.
`inventory_complete=false` and `full_rewrite_complete=false` remain fixed.
