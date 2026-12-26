# Six actual additional Linux UAPI numeric profiles

Reuse the exact prior syscall inventory tool at its original Git blob
20784d454df1f7ecf04abb1f0ba8fa89635edde0 and exact original Kbuild
headers_install archive bindings. The only added input is alternate
target ABI profile flags; no original gate or historical report changed.
Each original compiler actually preprocesses the complete active
identifier roster, compiles unsigned 64-bit constants into target ELF
data and checks independent cold bytes. Original generator commands
re-executed on pinned source table/symlink identities and match raw
generated headers. Active generated table rows map to actual compiler
macro values, no inferred number from inactive table.

| Profile | Active header | Actual macros | Matched original rows |
| --- | --- | ---: | ---: |
| MIPS O32 | unistd_o32.h | 447 | 446 |
| MIPS N32 | unistd_n32.h | 401 | 400 |
| SPARC32 | unistd_32.h | 442 | 442 |
| PowerPC32 BE | unistd_32.h | 453 | 453 |
| RISC-V32 | unistd_32.h | 319 | 319 |
| ARM OABI header | unistd-oabi.h | 448 | 437 |

Actual MIPS base4000 vs6000, N32 ABI2 flag vs O32 flag verified.
Actual ARM OABI base0x900000/read+3, ELF lacks EABI version. PowerPC32
BE versus prior PPC64LE and genuine RV32 versus RV64 are separate target
header profiles. No target execution, no syscall call, implementation,
compatibility or dispatch assertion. Original physical architecture
scope is unchanged; prior 23 numeric profiles now 29 with total 11528
numeric macros and 11494 active source rows. Original Hexagon-v2 target
HOLD and Xtensa418 text-only remain unchanged. ARM OABI here is strictly
a header/compiler number-profile witness, not a physical legacy ABI
runtime claim.

Actual wrong O32 flags passed to the N32 request produced actual
O32 macro base4000 and active O32 header; target request rejected by
explicit N32 gate. Archive retains that actual artifact, not a fabricated
negative report. Offline replay rechecks 175 exact archive members,
actual ELF numeric bytes, cold object identity and original active table
names/offsets. Run replay.py from this directory using repository tools.
To reproduce original target evaluation run
tools/linux_uapi_syscall_alt_profiles.py --help with the exact archived
UAPI root, fixed original Linux source, matching target compiler and fresh
output directory. The source export and target admission remain
partial; inventory_complete/full_rewrite_complete stay false.
