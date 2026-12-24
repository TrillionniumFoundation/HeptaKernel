# Ordinary errno display labels, v1

The exact original Linux lib/errname.c and pinned errno headers at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d define the x86-64/asm-generic label table. This HIA candidate receives an ordinary signed-32-bit errno number (low 32 bits of a scalar), and only returns a display label into a caller-owned output view. It does not execute, interpret, enforce or change an error policy, system call, kernel logging or device configuration. It is not the original static pointer ABI: known labels return the length excluding NUL and write label plus NUL, unknown labels return UINT64_MAX without access, and insufficient capacity returns 2^63 without modification. Production pointer identity, original static kernel storage, non-generic architecture errno maps (including MIPS/PARISC), and full Linux integration remain HOLD.

The deterministic generator enumerates the original table's label roster against the pinned generic and internal errno definitions, retaining the canonical alias names and intentional gaps. Generated native lookup uses ordinary scalar constant groups and three packed words, not a C callback or external table implementation. Original C is compiled unchanged using exact errno headers and the pinned abs macro with kernel-style -fno-strict-overflow. Independent Python table lookup verifies all result bytes. Actual native graph has one module, one export and zero native imports/relocs. It covers all 149 names at both signs, every integer -2048..2048, INT_MIN/MAX, random scalar high bits, byte-exact output bounds and 596 short-output no-write cases. There were 12,887 valid rows, 10 original no-access unknown rows, and 38,691 original C O0/O2/O3 comparisons. Actual compiled changed EIO label (EJO) differs from the unchanged original and model.

Reproduce:

    python3 -B tests/linux_errname_native_v1.py --generate
    python3 -B tests/linux_errname_native_v1.py --compiler /path/to/qualified-hia-compiler --report /tmp/errname.json

There is one original global candidate and one private helper semantic profile. No production symbol has been replaced.
