# Evaluated Kconfig include union, revision 2

Rejoin the original x86, ARM64/RISC-V, recovered ARM and the further
PowerPC/s390/MIPS/LoongArch evaluated Kbuild artifacts. The earlier 15-profile
join is retained unchanged. This revision reconstructs **27 actual profiles**,
9 Kbuild ARCH requests, 8 physical architecture directories, 46,368 evaluated
include memberships, 1,847 distinct parsed include files and 1,684 common
across all 27. The original lexical inventory still has 1,942 candidates;
96 have not been observed in this bounded evaluated union. The one actual
non-lexical parsed dependency remains the recovered original
`arch/arm/Kconfig-nommu` blob, not an inferred filename from a new regex.

```sh
python3 validation/linux-kconfig-evaluated-inventory-r2-20261224/replay.py
```

The exact membership and union tables reconstruct byte-for-byte from the
qualified profile evidence; no other architecture or configuration is
promoted. This is not a complete Linux configuration inventory, linked object
set, Linux kernel build, boot, or HIA compatibility. Both completeness flags
remain false.
