# Hexagon original Kbuild evaluation: requested ISA HOLD

Genuine LLVM 19.1.7 clang/ld.lld evaluated three untouched pinned Linux
ARCH=hexagon profiles. Original 21/21 upstream testconfig passed; all
three raw configurations, auto.conf and dependency commands match the
independent cold replays. Original compiler/linker guard and
`--target=hexagon-linux-musl` are physically bound.

However original CONFIG_HEXAGON_ARCH_VERSION=2, and the original
arch/hexagon/Makefile uses cc-option for `-mv2`. Clang's real requested
option probe refuses it. The actual default compiler macro reports
`__HEXAGON_ARCH__=60`; genuine default target relocatable ELF is machine
164, 32-bit LE. This is not evidence of ISA v2 compilation. The exact
per-profile requested-option stderr, fallback macro outputs and ELF bytes
are retained. The gate returns exit 2 with
`PARTIAL_EVALUATED_HEXAGON_FALLBACK_HOLD`.
This archive may be replayed offline to verify evidence, but is deliberately
excluded from the qualified original-profile aggregate. No full runtime
or generated kernel qualification is asserted.

Recheck: `python3 validation/linux-kconfig-evaluated-hexagon-hold-20261224/replay.py`.
