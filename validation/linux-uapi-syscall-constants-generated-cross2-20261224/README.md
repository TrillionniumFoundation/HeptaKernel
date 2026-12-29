# Ten actual target syscall preprocessing and original generator replays

The original x86_64, i386 and genuine x32 targets were rerun with the
additional exact original Kbuild syscallhdr command proof. Seven additional
real targets now also enumerate their complete installed-header macro
namespace and actual compiler-emitted read-only ELF constant section.

| target | actual numeric constants | matched active original table rows |
|---|---:|---:|
| x86_64 | 387 | 386 |
| i386 | 463 | 462 |
| x32 | 376 | 375 |
| arm64 | 328 | 328 |
| arm | 436 | 425 |
| riscv64 | 329 | 329 |
| powerpc64le | 425 | 425 |
| s390x | 391 | 391 |
| mips64el N64 | 377 | 376 |
| loongarch64 | 325 | 325 |

Actual original headers_install trace commands determine exact ABI filters,
offset, input table and generated header path. The original pinned script
regenerates all 22 recorded syscall headers to their exact original raw
generated input bytes. Actual target -M dependency output determines ten
active generated headers; inactive generated compat headers reproduced
but not counted as target macro evidence. All 3,822 active original table
rows exactly match 3,837 actual numeric macros; additional macros independently
bind to actual included installed headers. ARM private base/range values and
MIPS N64 base are metadata, separate from numeric call names and aliases.
Wrong original ARM64 rlimit filter actually omits getrlimit/setrlimit and
wrong MIPS N64 offset actually produces raw read=0 rather than actual
target read=5000; both raw generator identities mismatch the real archive.

ARM64 syscall_64.tbl is a genuine original symlink to scripts/syscall.tbl: its separate symlink text/Git blob and resolved regular table blob/raw bytes are verified instead of treating a symlink blob as table contents.

No target was executed. These are visible numbers and original source table
metadata only, not syscall implementation, runtime compatibility or complete
Linux/HIA behavior. Original prior x86 scope remains unchanged.
Replay: python3 validation/linux-uapi-syscall-constants-generated-cross2-20261224/replay.py
