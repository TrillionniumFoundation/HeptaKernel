# Genuine cross-target Linux Kconfig evaluation

This extends the bounded x86 `tools/linux_kconfig_evaluated.py` lane without
changing it or its original evidence. `tools/linux_kconfig_evaluated_cross.py`
uses the same pinned Linux commit/root tree and immutable materialized source
verification, plus a real target compiler, assembler and linker. It does not
use host GCC with a different `ARCH` label. The first cross checkpoint requests were (the later extended profiles are documented in `linux-kconfig-evaluated-cross2.md`):

| `ARCH` | Required target GCC prefix/triple | Expected architecture symbol |
|---|---|---|
| `arm64` | `aarch64-linux-gnu-` / `aarch64-linux-gnu` | `CONFIG_ARM64` |
| `riscv` | `riscv64-linux-gnu-` / `riscv64-linux-gnu` | `CONFIG_RISCV` |
| `arm` | `arm-linux-gnueabihf-` / `arm-linux-gnueabihf` | `CONFIG_ARM` |

Restore the fixed Linux sources as in `linux-kconfig-evaluated-x86.md`. In
addition, the ARM root actually contains a `source` directive naming
`arch/arm/Kconfig-nommu` (even though the statement occurs within `if !MMU`).
That tracked file falls outside the original lexical selection that recognizes
only the basename `Kconfig` or a basename beginning `Kconfig.`. The original
ARM attempt actually failed on the missing include; materialize this exact
tracked source blob separately before attempting ARM:

```sh
git -C linux-pinned sparse-checkout add '/arch/arm/Kconfig-nommu'
```

The original 1,942 lexical candidate count is unchanged. The cross gate admits
actual Kbuild `deps_config` entries by pinned regular Git blob and canonical
path, **not** by a basename heuristic; every observed include is verified even
when outside the previously bounded lexical set. It is not a new assertion of
all-architecture inventory completeness.

Use the real cross tools and host compiler in the explicit tool search path.
A workspace-local Debian snapshot toolchain may require its host-side binutils
shared libraries directory (`--cross-library-path`), not target ELF libraries
as host libraries. The actual tool versions, resolved GCC target triple,
compiler-internal binary hashes and tool hashes are recorded. The gate checks
that genuine compile and relocatable link probes emit the expected ELF machine,
class and byte order, including each profile's actual resolved width and byte
order (rather than assuming RISC-V configuration width). Original Kbuild gets
`ARCH=<target>`, `CROSS_COMPILE=<prefix>`, target `CC`/`LD` and host `HOSTCC=gcc`.
The generated dependency file must bind the actual architecture, CC and LD.

```sh
python3 tools/linux_kconfig_evaluated_cross.py --source ./linux-pinned \
  --out ./cross-arm64-new --arch arm64
python3 tools/linux_kconfig_evaluated_cross.py --source ./linux-pinned \
  --out ./cross-riscv-new --arch riscv
python3 tools/linux_kconfig_evaluated_cross.py --source ./linux-pinned \
  --out ./cross-arm-new --arch arm
```

Optional explicit workspace-local tool selection:

```sh
python3 tools/linux_kconfig_evaluated_cross.py --source ./linux-pinned \
  --out ./cross-arm64-new --arch arm64 \
  --tool-path "$CROSS_BIN:$HOST_BIN:$PATH" \
  --cross-library-path "$CROSS_HOST_LIB" \
  --bison-data "$BISON_DATA" --pytest-path "$PYTEST_MODULES"
```

Actual original `defconfig` (ARM selects the original `multi_v7_defconfig`),
`allnoconfig` and `allmodconfig` run in fresh initial directories. The gate
requires an independent fresh cold `olddefconfig` and `syncconfig` result to
match raw `.config`, `auto.conf`, `auto.conf.cmd`, resolved maps and parsed
include dependencies, then collects and passes exactly the original 21
upstream `testconfig` cases per requested architecture. Missing cross tools,
a host compiler advertised under the cross-tool name, wrong ELF identity,
wrong architecture/width/CC/LD, source changes or any genuine Kbuild refusal
fail closed. The final result is partial: `inventory_complete=false` and
`full_rewrite_complete=false`; neither probe ELF nor Kconfig is a kernel build,
a boot, a Linux functional compatibility result, or HIA implementation.
