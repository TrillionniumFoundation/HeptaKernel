# Genuine ARM64/RISC-V Kconfig checkpoint

The fixed Linux source identity, physical 1,942 Kconfig candidates and 4,453
materialized leaves are unchanged from the evaluated x86 lane. The actual
Debian snapshot toolchain packages (51 package SHA-256 values in the artifact)
were unpacked into a private host workspace. ARM64 GCC identified its target as
`aarch64-linux-gnu`; RISC-V GCC identified `riscv64-linux-gnu`. The default
and every resolved profile were genuine target ELF relocatable compile and
link probes, machine 183 and 243 respectively, both 64-bit little-endian in
these profiles. This is not a kernel build.

| ARCH | Original profile | Serialized symbols | Active assignments | Explicit unset | `y` | `m` | Parsed dependencies |
|---|---|---:|---:|---:|---:|---:|---:|
| arm64 | defconfig | 9,950 | 4,955 | 4,995 | 3,295 | 1,539 | 1,711 |
| arm64 | allnoconfig | 1,045 | 495 | 550 | 437 | 0 | 1,711 |
| arm64 | allmodconfig | 15,804 | 15,658 | 146 | 4,949 | 10,441 | 1,711 |
| riscv | defconfig | 5,583 | 1,802 | 3,781 | 1,483 | 223 | 1,712 |
| riscv | allnoconfig | 888 | 441 | 447 | 392 | 0 | 1,712 |
| riscv | allmodconfig | 15,078 | 14,928 | 150 | 4,551 | 10,111 | 1,712 |

All six actual Kbuild initial/cold raw config, auto.conf and auto.conf.cmd
results were byte-identical. The original upstream `testconfig` collected and
passed exactly 21 tests independently per target. Five new cross unit tests
and the earlier nine x86 tests passed; genuine missing-cross-compiler and
host-GCC-disguised-as-ARM64 CLI controls refused and yielded no report.

The separate original ARM sparse attempt failed on `arch/arm/Kconfig-nommu`;
its normalized failure log and original raw hash are retained, independently
of the ARM64/RISC-V successes. This nonstandard basename is outside the
original lexical `Kconfig`/`Kconfig.*` candidate scope. No failed ARM profile
is included in these six positive results; a separate checkpoint documents
restoring and evaluating this original include.

`evidence.tar.xz` contains 97 members: exact configuration/auto.conf bytes,
source and dependency/symbol maps, genuine compiled/linked ELF probe bytes,
actual reports and normalized logs. As in the x86 checkpoint, the generated
`auto.conf.cmd.normalized` replaces only the absolute `srctree` guard; full
raw cold equality remains recorded by original hashes, and its exact parsed
dependency paths/OIDs remain intact. `replay.py` verifies the saved artifacts
and target ELF headers, not a new original upstream execution.

```sh
python3 validation/linux-kconfig-evaluated-cross-20261224/replay.py
```

The new source runner and reproducible host-toolchain requirements are in
`docs/linux-kconfig-evaluated-cross.md`. Scope is the two added evaluated
architecture directories only. Existing lexical and kernel obligations are
unchanged; `inventory_complete=false` and `full_rewrite_complete=false`.
