# Separate actual LoongArch32 LLVM UAPI numeric header profile

Original archived LoongArch64 GCC UAPI export contains both generated
unistd headers. Old exact GCC gate remains intact: its actual
ilp32s/la32r compile refuses those options. Existing separately
pinned LLVM19 emits actual ELF32 LoongArch little endian, soft-float
flag65, target macro GRLEN32 and long/pointer4 using target triple
loongarch32-linux-gnu and -mabi=ilp32s. Explicit -march=la32r is
also actually refused by this compiler, so no La32r/core or runtime
qualification claimed. This is independently named alternate compiler
header-only evidence, not a bypass/relabeling of prior GCC64 target.

Actual cold preprocessor/ELF objects agree, original generated
unistd_32.h is the sole active table header; pinned original
syscallhdr command and source table reproduce both archived generated
headers byte-for-byte. 317 actual numeric macros and 317 exact active
source rows. Saved actual ELF and generator/table data independently
verified by replay.py. Including prior 29 inventory profiles, total
30 numeric profiles, 11845 macro rows, 11811 active matched table rows.
Physical architecture count unchanged; Xtensa418 text-only and original
Hexagon-v2 target HOLD unchanged. No target execution, syscall behavior,
dispatch or complete inventory/rewrite claim.
