# Six further genuine target Kconfig results

The fixed Linux tree is unchanged. 7,128 materialized tracked leaves,
including all 1,942 original lexical Kconfig candidates, were verified.
Actual original Kbuild initial and fresh cold profiles passed 18/18; each
of six original `testconfig` invocations collected and passed all 21 cases.
The 74 fixed Debian target package hashes and actual tool/internal compiler
identities are retained. Original `.config`, `auto.conf`, `auto.conf.cmd`
raw bytes agree initial/cold for every result. Actual per-profile ELF target
width, endian, machine, and ARC ISA were checked by genuine compiler/linker.

| ARCH | Original profile | Active assignments | Modules | Parsed includes | Actual target |
|---|---|---:|---:|---:|---|
| alpha | defconfig | 615 | 65 | 1,686 | 64 LE, ELF36902 |
| alpha | allnoconfig | 237 | 0 | 1,686 | 64 LE, ELF36902 |
| alpha | allmodconfig | 13,799 | 9,835 | 1,686 | 64 LE, ELF36902 |
| sparc64 | defconfig | 945 | 116 | 1,693 | 64 BE, ELF43 |
| sparc64 | allnoconfig | 283 | 0 | 1,693 | 64 BE, ELF43 |
| sparc64 | allmodconfig | 14,099 | 9,903 | 1,693 | 64 BE, ELF43 |
| m68k | defconfig | 1,485 | 704 | 1,691 | 32 BE, ELF4 |
| m68k | allnoconfig | 209 | 0 | 1,691 | 32 BE, ELF4 |
| m68k | allmodconfig | 12,233 | 8,815 | 1,691 | 32 BE, ELF4 |
| parisc | defconfig | 978 | 166 | 1,688 | 32 BE, ELF15 |
| parisc | allnoconfig | 270 | 0 | 1,688 | 32 BE, ELF15 |
| parisc | allmodconfig | 13,833 | 9,752 | 1,688 | 32 BE, ELF15 |
| sh | defconfig | 664 | 19 | 1,711 | 32 LE, ELF42 |
| sh | allnoconfig | 261 | 0 | 1,711 | 32 LE, ELF42 |
| sh | allmodconfig | 10,304 | 7,283 | 1,711 | 32 LE, ELF42 |
| arc | defconfig | 479 | 0 | 1,690 | 32 LE, ARCv2 ELF195 |
| arc | allnoconfig | 244 | 0 | 1,690 | 32 LE, ARCv2 ELF195 |
| arc | allmodconfig | 13,468 | 9,441 | 1,690 | 32 BE, ARCv2 ELF195 |

Actual independent extra compiler capability objects for ARCcompact ELF93,
ARCv2 ELF195, and SuperH little/big endian are also preserved separately;
these are **not** additional original Kbuild profiles. The exact original
Linux ELF-machine constants and ARC ISA mapping headers are included. The
three new alias/ISA/endian unit tests and all nineteen previous evaluated
Kconfig unit tests passed (22 total). No earlier artifact was rewritten.

The 290-member archive has two exact parts and replays all 18 saved profiles,
including real per-profile target objects and original pinned dependency
maps. Only local source/build path prefixes in derived logs and the original
`srctree` guard in `auto.conf.cmd` are normalized; raw local equality hashes
are in the reports. Exact source/profile maps, configs, auto.conf, ELF objects
and machine source header bytes are retained.

```sh
python3 validation/linux-kconfig-evaluated-cross3-20261224/replay.py
```

See `docs/linux-kconfig-evaluated-cross3.md` for real reruns. The scope adds
six physical source directories and six ARCH requests, not Linux/HIA kernel
implementation or complete inventory. Both completeness flags remain false.
