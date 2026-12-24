# Actual evaluated Kbuild include union

This is an offline projection of the three earlier genuine Linux Kbuild
result packages (x86, ARM64/RISC-V, and recovered ARM), not a further Kconfig
execution or a revised lexical source inventory. The tool verifies the saved
archive member hashes and root identities, then joins dependency rows in their
original parse order and preserves each physical Git blob identity.

It records 15 actual profiles, 5 Kbuild ARCH values, 4 physical architecture
source directories, 25,833 membership rows, 1,789 distinct parsed files, and
1,695 files common to all 15 profiles. Of the original 1,942 physically selected
lexical Kconfig candidates, 154 have not appeared in this bounded actual union.
Exactly one actual parsed dependency is outside that earlier lexical basename
scope: `arch/arm/Kconfig-nommu`, pinned blob
`36c80d3dd93f2fe64f83d21482ba74fe9fe8cf88`, observed in all three recovered ARM
configurations. The real initial ARM failure established that this is not just
a possible name inferred from a scanner.

The existing 21-architecture lexical matrix remains unchanged. This actual
include union is not an inventory of active symbols, linked kernel objects,
or all configurations or architectures. It preserves
`inventory_complete=false` and `full_rewrite_complete=false`.

`tables.tar.xz` includes the exact joined membership and union tables. To
reconstruct and compare them byte-for-byte from the original saved artifacts:

```sh
python3 validation/linux-kconfig-evaluated-inventory-20261224/replay.py
```
