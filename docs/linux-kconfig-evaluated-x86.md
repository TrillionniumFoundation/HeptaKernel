# Evaluated Linux x86 Kconfig profiles (bounded host oracle)

`tools/linux_kconfig_evaluated.py` invokes the actual upstream Kbuild and
`scripts/kconfig/conf` from the existing Linux source lock. This is a separate
**evaluation** lane from `linux_kconfig_profile_matrix.py` and the 21-directory
lexical possible-root inventory. Neither lane is evidence of a complete HIA
kernel implementation. The status remains
`PARTIAL_EVALUATED_BOUND_X86_KBUILD_PROFILES`, with `inventory_complete=false`
and `full_rewrite_complete=false`.

## Restore the fixed source

The existing lock records Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` and
its root tree `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`. Use the upstream read
mirror already identified there, not an unpinned current Linux source.

```sh
git clone --filter=blob:none --depth=1 --branch v7.3.4 --no-checkout \
  https://github.com/gregkh/linux.git linux-pinned
cd linux-pinned
git sparse-checkout init --no-cone
printf '%s\n' '/Makefile' '/Kbuild' '/Kconfig' '/Kconfig.*' \
  '**/Kconfig' '**/Kconfig.*' '/scripts/' '/arch/*/Makefile' \
  '/arch/*/Makefile.*' '/arch/*/configs/' '/arch/x86/' \
  '/include/linux/compiler*' '/include/linux/kconfig.h' \
  '/include/uapi/linux/version.h' '/rust/Makefile' '/rust/Kconfig' \
  '/tools/objtool/Makefile' '/COPYING' | git sparse-checkout set --no-cone --stdin
git checkout --detach 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d
git rev-parse HEAD HEAD^{tree}
cd ..
```

The gate verifies the fixed commit and tree, the 96,081 tracked leaf index,
all 1,942 path candidates matching the existing physical Kconfig selection,
all tracked files beneath `scripts/`, the root and x86 configuration inputs,
and every physically materialized leaf's Git blob identity and mode. Unknown
files (including ignored ones) and symlink-parent escapes are refused. This
sparse checkout is sufficient for the tested evaluation, not for a full Linux
kernel build. The gate accepts an exact larger clean checkout too.

## Actual entry point

Use a host toolchain containing GCC, binutils, GNU make, GNU Bison, Flex, M4,
Python and pytest. `--tool-path` selects the explicit host `PATH` and the
optional `--bison-data`/`--pytest-path` support an unpacked local toolchain.
No package manager action occurs inside the gate. The original tools and
source are not replaced. For a complete six-profile run:

```sh
python3 tools/linux_kconfig_evaluated.py --source ./linux-pinned \
  --out ./kconfig-evaluated-new
```

Or run the two architecture requests independently, using fresh output
folders and identical tool inputs:

```sh
python3 tools/linux_kconfig_evaluated.py --source ./linux-pinned \
  --out ./kconfig-x86-64-new --arch x86_64
python3 tools/linux_kconfig_evaluated.py --source ./linux-pinned \
  --out ./kconfig-i386-new --arch i386
```

Each request uses `ARCH=x86_64` or `ARCH=i386` (both derive `SRCARCH=x86` in
Kbuild), plus `defconfig`, `allnoconfig`, and `allmodconfig`. Each initial lane
runs the original Kbuild target with `O=<fresh directory>`, then the original
`syncconfig` internal target to materialize `include/config/auto.conf` and
`include/config/auto.conf.cmd`; it verifies the original `.config` is unchanged
by that step. Kbuild actually builds `conf` from the pinned C, Flex and Bison
sources. The tool checks that the generated architecture and 64BIT agree with
the requested ARCH; it reconciles every emitted `.config` assignment with
`auto.conf` (Kconfig C code escapes quoted strings in `.config`, not auto.conf,
and writes explicit unset only to `.config`). The raw generated dependency
list, in its observed order, is verified path-by-path against the exact Git
blob identities. This is parsed-source reachability, **not** selected/linked
kernel objects.

A cold, separate build and HOME receive only the original `.config`; the
original `olddefconfig` and `syncconfig` re-evaluate it. The gate requires
byte equality of `.config`, `auto.conf`, and `auto.conf.cmd`, and equal
resolved symbol and evaluated dependency maps. Each architecture invocation
also runs original upstream `make testconfig`; the pinned 21 original tests
must be collected and all pass, without failures or skips. The final source
inventory is rehashed again. Local raw logs and files remain in each output
folder. `report.json` is produced only after every selected profile and oracle
passes. Command arguments in the report use `<LINUX>` and `<OUT>` rather than
host-specific paths; raw log hashes bind the locally retained streams.

New unit tests:

```sh
python3 -m unittest discover -s tests -p test_linux_kconfig_evaluated.py -v
```

The existing lexical Kconfig tests and historical inventory remain separate.

## Boundaries

- Two Kbuild ARCH values, **one** of 21 physical architecture directories;
  no claim for the other architectures/cross-compilers or for arbitrary user
  configs, `randconfig`, modules, kernel objects, link, boot or HIA equivalence.
- `serialized_symbols`, `active_assignments`, `explicit_unset`, `y`, and `m`
  count the actual persisted config values; options omitted by Kconfig are
  not inferred as absent from the source. A numeric or string assignment is
  not a boolean feature activation.
- Kconfig compiler/macro decisions depend on toolchain inputs. Reported
  config identities are bound to the actually used tool versions and the
  original Kbuild environment, not portable universal golden answers.
- The raw `.config`/auto.conf/dep-file outputs are identical in the successful
  cold lane; the generated `conf` executable hash is reported separately
  because independent build directory paths can affect the compiled binary.
- A different commit/root, missing/modified source, unsupported ARCH/profile,
  malformed/duplicate generated records, mismatched cold results, original
  test failure, or missing tools refuse the gate. No fallback lexical result
  is promoted to evaluated evidence.
