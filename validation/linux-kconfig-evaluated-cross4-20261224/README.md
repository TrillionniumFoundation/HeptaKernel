# Pinned original Linux Kconfig: PA-RISC64, OpenRISC, Nios II and MicroBlaze

This fourth cross-target checkpoint runs the original pinned Linux Kconfig
Kbuild entrypoint for `defconfig`, `allnoconfig`, `allmodconfig` and
`syncconfig`, then independently cold `olddefconfig` and `syncconfig` with a
fresh output/home. All 12 raw .config, auto.conf and auto.conf.cmd pairs match
before local-path normalization. Each of the four original upstream
testconfig runs collected and passed exactly 21 cases.

| ARCH | actual target compiler | ELF class/endian/machine | profiles |
|---|---|---|---|
| parisc64 | hppa64-linux-gnu GCC 14.2 / GNU ld 2.44 | 64 / BE / 15 | 3 |
| openrisc | or1k-elf GCC 14.2 / GNU ld 2.44 | 32 / BE / 92 | 3 |
| nios2 | nios2-buildroot-linux-gnu GCC 13.3 / GNU ld 2.41 | 32 / LE / 113 | 3 |
| microblaze | microblazeel-buildroot-linux-gnu GCC 15.3 / GNU ld 2.45.1 | 32 / LE / 189 | 3 |

The OpenRISC compiler is freestanding bare-metal, not a Linux userspace
toolchain. The Nios II and MicroBlaze compiler archives were independently
retrieved from Bootlin and matched the respective official published SHA256
before extraction; the acquisition records are retained in the archive.
PA-RISC64 is an alias of PA-RISC's physical tree, not an extra physical
architecture. These exact probes establish target identity, not a full kernel
compile or runtime. The existing lexical and previous evaluated gates remain.

Replay retained bytes: `python3 validation/linux-kconfig-evaluated-cross4-20261224/replay.py`.

Scope is partial: CSKY, Hexagon, Xtensa, UML not qualified here. No complete
kernel rewrite, all-config, kernel boot, runtime, syscall, driver or full ABI
acceptance is claimed.
