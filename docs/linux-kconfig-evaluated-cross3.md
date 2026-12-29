# Six further genuine target Kconfig evaluations

The original Linux pin and physical candidate roster are unchanged. The
runner now includes these additional target/compiler pairs:

| ARCH | Original SRCARCH | GCC cross target | Original default |
|---|---|---|---|
| alpha | alpha | alpha-linux-gnu | defconfig |
| sparc64 | sparc | sparc64-linux-gnu | sparc64_defconfig |
| m68k | m68k | m68k-linux-gnu | multi_defconfig |
| parisc | parisc | hppa-linux-gnu | generic-32bit_defconfig |
| sh | sh | sh4-linux-gnu | shx3_defconfig |
| arc | arc | arc-linux-gnu | haps_hs_smp_defconfig |

Materialize these original architecture sources and original ELF machine
identity header in the fixed checkout:

```sh
git -C linux-pinned sparse-checkout add '/arch/alpha/' '/arch/sparc/' \
  '/arch/m68k/' '/arch/parisc/' '/arch/sh/' '/arch/arc/' \
  '/include/uapi/linux/elf-em.h'
```

The same actual runner and local toolchain workflow in
`linux-kconfig-evaluated-cross.md` applies, using the genuine selected target
compiler, linker and original `ARCH`. SPARC64 is a Kbuild ARCH alias for the
physical `arch/sparc` directory; both requested ARCH and actual SRCARCH are
recorded and independently verified. ARC original Kconfig resolves its ISA
choice; a real ARCcompact compiler/linked ELF93 and ARCv2 ELF195 are distinct
modes. The compiler must actually emit the configured endian/width/ISA
relocatable ELF. The separate ARCcompact toolchain capability probe does not
mean a tested Kbuild profile used ARCcompact: all three observed original ARC
profiles in this checkpoint selected ARCv2. The SuperH and ARC separate
endianness probes likewise are not extra Kbuild configurations.

As in prior scopes, all original config/auto.conf/auto.conf.cmd raw files are
checked against fresh cold output, generated dependency paths are bound to
original Git blobs, and the original pinned Linux 21-case testconfig must
pass. Unsupported targets or compiler modes refuse; no completeness flag is
promoted. This is a real original configuration evaluation, not a Linux or
HIA kernel build/boot/behavior result.
