# M68K compact BE copied-time ABI
The original fixed Linux internal timespec64 on actual m68k target has
size 12, alignment 2, tv_nsec offset 8; the internal pair size/stride
is 24/12. This differs from prior SPARC32 padded size 16 and little-endian
i386. Actual exported header dependencies were restored from the original
Kbuild UAPI archive, including asm/bitsperlong.h (the direct raw header
attempt without the generated wrapper was correctly rejected).
Eight explicit pure HIA supplied-value exports adapt the original older
ILP32 byte-field projections to compact big-endian layout. The generic
new author can reproduce the historical frozen SPARC32 generated source
byte-for-byte; the prior source is unchanged.

Two complete cold test runs reproduced the exact receipt. Each:
752 cases per provider, two independently compiled native x64 HIA objects,
two exact prior compact i386 providers compared through explicit endian
serialization, 96 invalid-length no-write guards, three actual compiled
mutants rejected (high vs low 32 bits, pair stride, sign fill). Original
pinned Linux C copied-value bodies ran actual freestanding m68k ELF32
under the independently identified QEMU user-mode emulator, O0/O2 exit 0
and altered expected vector exit 2. Only ordinary process termination is
used by the test executable. No actual system clock, timer, user address
access, syscall implementation/dispatch, or physical target HIA claim.
The 144-export prior current joint provider remains unchanged, and these
eight new independent exports have not been jointly qualified.
