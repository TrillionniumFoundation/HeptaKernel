# Explicit MIPS64 Kconfig profile
The earlier generated MIPS32 default remains unchanged. This new named upstream
`loongson3_defconfig` is one further configuration of the same MIPS architecture:
MIPS64 little-endian with O32 and N32 compatibility selected. Both independent fresh
Kbuild trees used the pinned Linux source and the actual Debian MIPS64 cross GCC /
binutils, executed the original named defconfig, syncconfig and all 21 upstream
testconfig tests. Both physical .config, auto.conf, and auto.conf.cmd were identical;
the latter is archived with only its absolute source root normalized. The .config
also matches the prior independent supplied ustat verification.
The first run without restored cross host shared-library path failed at ld identity;
the successful retry binds actual cross library bytes. Wrong architecture and
mismatched generated auto.conf reject. No additional physical architecture, no
kernel build/runtime/dispatch, no claim all Kconfig configurations are explored.
Run `python3 replay.py` for the offline archived evidence check; use the independent
`tools/linux_kconfig_explicit_mips64.py` with originally pinned local tools and source
for actual Kbuild replay.
