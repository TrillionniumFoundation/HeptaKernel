# Native UML original Kbuild evaluation

Pinned Linux ARCH=um uses actual host x86_64 GNU GCC/binutils. Original
`defconfig`, `allnoconfig`, and `allmodconfig` qualified with real
32-/64-bit GCC compilation and relocatable link, physical UML/x86 source
binding, original syncconfig and byte-identical independent cold replay.
Resolved profiles: 64-bit LE ELF62, 32-bit LE ELF3, 64-bit LE ELF62.
Original Linux testconfig: 21/21. This is a distinct UML physical source
directory; no UML kernel execution or full ABI acceptance is asserted.

Recheck: `python3 validation/linux-kconfig-evaluated-um-20261224/replay.py`.
