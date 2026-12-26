# Explicit ARCH=sparc SPARC32
The previous ARCH=sparc64 fixed profiles are unchanged. This separate original
ARCH=sparc sparc32_defconfig is true SPARC32 big-endian. Both fresh Kbuild
outputs ran named defconfig, syncconfig and all 21 upstream testconfig tests.
Target GCC emits actual ELF32 BE SPARC with the pinned Makefile's v8 options
-m32 -mcpu=v8 -mno-fpu -Wa,-Av8; ld -m elf32_sparc links it. Both cold raw
config/auto.conf/dependency bytes equal; archive normalizes only source root in
the dependency file and holds verdict lines. Wrong ARCH guard and changed
auto.conf reject. Run python3 replay.py for offline evidence; tools/linux_kconfig_explicit_sparc32.py
runs actual Kbuild again with pinned environment. No kernel build, runtime,
physical CPU execution, or full rewrite claim.
