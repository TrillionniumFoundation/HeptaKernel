# Generic padded ILP32 little-endian copied-time ABI
Actual MIPS O32 target compiled the original pinned internal timespec64
size16/align8, pair32/stride16 (not i386 compact12 or SPARC32 BE).
The generic new eight pure HIA exported projections implement copied
padded32 LE records only. Physical original target headers were restored
from the original Kbuild export archive. The generic endian generator
reproduces both historic SPARC32 BE and the new M68K compact BE HIA source
byte-for-byte; their frozen sources remain unchanged.

Two complete cold suites yielded the same receipt. Each ran 880 supplied
cases/provider against independently compiled native HIA and exact older
compact i386 provider (explicit padding projection), 96 invalid-length
no-write guards, 64 ignored input-padding pairs, 3 real compiled mutants.
Original pinned C copied-value bodies in actual O32 ELF32 LE QEMU-user O0/O2
returned zero; changed expected vector returned 2. Actual separate O0/O2
original C padding reads preserved sentinel 0x5a (rc0). HIA canonical
zero-padding is its explicit output policy, not a claim original C zeros
padding; named values compared only. Only ordinary process termination is
used in the reference. No actual clock/syscall dispatch/usercopy or live
system state. No MIPS physical HIA execution claim.
The 144 historical joint provider stays unchanged; 160 active independent
exports now verified with 16 newer exports not jointly qualified.
