# Original Linux stack configuration crosswalk (metadata only)

Twelve stock evaluated config profiles from exact remote #436 `3615829b`: x86_64, i386, arm64, riscv × defconfig/allnoconfig/allmodconfig. Both initial and cold `.config`/`auto.conf` identities match their pinned original summaries, giving 48 actual hash reads. Nine exact original Linux headers at `7595a62d` checked by Git blob and SHA-256, then only their stack-size formula constants evaluated from the selected already generated config metadata. Two identical derived reports SHA-256 `aace7cd45400cd692d831dd01c6f6b0ded41876491f727175b326c090e75cdd2`.

| Original source target | Def / allno task+IRQ | Allmod task+IRQ | Distinct domain size from the selected original header |
|---|---:|---:|---|
| x86_64 | 16 KiB | 32 KiB (KASAN) | exception 8 KiB / 16 KiB with KASAN |
| i386 | 8 KiB | 8 KiB | other domain size not established here |
| arm64 | 16 KiB | 32 KiB (KASAN) | overflow 4 KiB |
| riscv | 16 KiB | 32 KiB (KASAN) | overflow 4 KiB |

The existing ordinary host 16 KiB/4 KiB-reserve guarded-thread gate is unchanged. A source size is not actual target execution, a caller budget, or proof of exception/IRQ behavior. Running original i386 user-mode C does not prove native i386 kernel stack. Larger original KASAN sizes do not relax the original ordinary limit; smaller distinct domains do not imply a candidate failure without actual entry/caller evidence. No target compile, boot, execution or full-Linux promotion; separate architecture gates remain open. Original headers and already evaluated config fixtures are supplied to the read-only script by path, not copied into this report.
