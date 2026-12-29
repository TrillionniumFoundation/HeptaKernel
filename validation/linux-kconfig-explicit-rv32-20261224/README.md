# Explicit generated RISC-V32 Kconfig profile
This separate original named rv32_defconfig evaluates the pinned original
arch/riscv/Makefile route: defconfig followed by the 32-bit.config merge and
conf --olddefconfig. Both independently fresh Kbuild trees ran the named
target, syncconfig, and upstream testconfig 21/21. The actual cross GCC emits
ELF32 RISC-V with -march=rv32imac -mabi=ilp32, and binutils links that object.
The previous RV64/default and physical architecture denominator remain unchanged.
The raw .config/auto.conf/dependency command are equal across both executions;
archive contains normalized source root only in dependency command and verdict
logs. Wrong architecture and changed generated auto.conf are rejected.
Run python3 replay.py for offline archived exact evidence. The same original
Kbuild entrypoint is tools/linux_kconfig_explicit_rv32.py. No live runtime, kernel
build, or all-config completion claimed.
