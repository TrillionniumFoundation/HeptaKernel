# Original Linux stack formula crosswalk: special targets

9 original evaluated config profiles (36 actual initial/cold .config and auto.conf hash reads) from exact #436 `3615829b`, seven fixed original Linux public header identities. Two identical reports SHA-256 `4abcb03ffc100bc3c9038203cc4e6b58135fd0299e9c304ee531e3d25d988dcb`.

| Original profile | defconfig | allnoconfig | allmodconfig |
|---|---:|---:|---:|
| CSKY | 8 KiB | 8 KiB | 8 KiB |
| UML | 16 KiB | 8 KiB | 16 KiB |
| Hexagon v60 | 4 KiB | 4 KiB | 4 KiB |

Source task-stack size only; all other domains are null/unestablished. UML is a stock user-mode configuration, not evidence of execution. No actual compile, target boot, runtime, failure, or gate change. The existing ordinary 16 KiB/4 KiB-reserve gate is unchanged.
