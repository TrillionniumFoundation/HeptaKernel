# Additional actual pinned Linux UAPI header exports

Four genuine architecture original `make headers_install` runs, each
independent cold export with exact original trace paths, installed header
bytes and real target compiler consumer object equality.

| original Kbuild ARCH / actual target | installed headers | physical | generated | read constant |
|---|---:|---:|---:|---:|
| powerpc / PPC64LE | 1014 | 1004 | 10 | 3 |
| s390 / s390x BE | 1020 | 1002 | 18 | 3 |
| mips / MIPS64EL N64 | 1004 | 997 | 7 | 5000 |
| loongarch / LoongArch64 LE | 998 | 972 | 26 | 63 |

The actual target probe uses only installed UAPI headers: statx/utsname/u64
layout assertions and the actual original read constant. The original
PowerPC, s390 and MIPS N64 syscall table rows and MIPS ABI base/header and
LoongArch asm-generic read definition are independently bound to actual
pinned Git blobs, not guessed from an architecture name. Real negative
controls: MIPS64 N64 cold export with wrong read number 5001 fails the
compiler static assertion and creates no object; the actual PowerPC export
gate refuses when the genuine cross compiler is absent. All four original
exports and target object cold comparisons pass. No syscall implementation,
runtime ABI or full kernel build/HIA rewrite claim.

Recheck: `python3 validation/linux-uapi-export-evaluated-cross2-20261224/replay.py`.
