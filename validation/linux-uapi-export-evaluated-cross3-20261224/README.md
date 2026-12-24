# Six additional real original Linux UAPI exports

Pinned original `make headers_install` and genuine target compilation,
independent cold export, exact traced installed/header input bytes and
consumer object equality.

| ARCH / target | installed | physical | generated | read |
|---|---:|---:|---:|---:|
| alpha / 64-bit LE | 998 | 990 | 8 | 3 |
| sparc64 / 64-bit BE | 1005 | 998 | 7 | 3 |
| m68k / 32-bit BE | 1001 | 981 | 20 | 3 |
| parisc / 32-bit BE | 992 | 980 | 12 | 3 |
| sh / 32-bit LE | 994 | 971 | 23 | 3 |
| arc / ARCv2 32-bit LE | 992 | 966 | 26 | 63 |

Each read number is independently bound to the exact original pinned syscall
table row (ARC uses the original common scripts/syscall.tbl); actual genuine
target objects were compiled using only installed UAPI headers. Real negative
control: the same actual SPARC64 compiler and its actual cold installed
headers compile with -m32, but emit ELF(18,1,2,1), not the required
ELF(43,2,2,1); target gate refuses that identity. The raw object is retained.
All six independent cold comparisons pass. This is original exported headers
and minimal target consumption, not kernel syscall execution or complete ABI.

Replay: `python3 validation/linux-uapi-export-evaluated-cross3-20261224/replay.py`.
