# Explicit named PowerPC big-endian profiles
Unlike the existing generated little-endian ppc64le_defconfig, these two
original named targets are ppc64_defconfig (64-bit big-endian, ELFv2) and
ppc44x_defconfig (32-bit big-endian, original CONFIG_44x). Each was independently
built in two fresh Kbuild outputs, with syncconfig and original 21/21 testconfig
each time, and genuine PowerPC architecture/width/endian target compile/link.
Actual generated ELF64 BE compiled/linked e_flags is 2 (ABI v2); ELF32 BE
e_flags is zero. The generic 32-bit object probe does not establish 44x core
execution. No Linux kernel build or runtime claim; no added physical arch.
Both prior raw config/auto.conf/dependency views are exact cold matches; archive
normalizes only the source root in dependency command and retains actual verdict
lines. Wrong architecture and wrong auto.conf reject. Run python3 replay.py for
offline archive checks. The original live Kbuild wrapper accepts --target with
one of the fixed two configurations.
