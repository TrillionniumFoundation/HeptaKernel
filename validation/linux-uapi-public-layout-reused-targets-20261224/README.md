# Nine extra real layout witnesses over existing numeric namespaces
All nine earlier same-number compiler profiles now also compile the same 103
public scalar/time/statx layout fields using exact original exported bytes
and exact original compiler twice. This adds 927 observed fields and 18
real target compiles (39 total layout witnesses / 4,017 fields / 78 compiles).
These are not nine new number namespaces or new physical architectures.

Five endian variants differ only in target_BE versus their canonical layout
reference. UML i386, UML x32 and ARM Thumb EABI match all 103 corresponding
fields. In contrast, the s39031 header consumer differs from s390x in 35
actual size/alignment/offset fields, including 32-bit long, pointer,
kernel_long and old timeval/time structures, despite the prior exact
same-number inventory. This is a header consumer only; no assertion of a
native 31-bit kernel or live compat behavior. Across the 39 witnesses there
are 14 distinct numerical value vectors (13 before; one new vector is
MIPS64 N64 big-endian).

The independent archive replay decodes physical objects, verifies prior
exported tree and dependency rows/compiler pin, computes all differences
against the exact original 30-profile report, and rejects actual O32 tagged
as N32 and actual ELF32 s390 labeled ELF64. Xtensa target HOLD and original
Hexagon-v2 HOLD unchanged. No target execution, runtime, actual FS/clock,
or full HIA/kernel implementation claim.
