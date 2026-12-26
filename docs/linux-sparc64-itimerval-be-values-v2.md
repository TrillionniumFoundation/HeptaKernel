# Correct actual SPARC64 native legacy timeval pair

This replaces the four v1 copied value profiles as one object: two
native LP64 contracts corrected, two compat32 contracts freshly
requalified (no new distinct semantics counted for the latter). Prior
v1 object/source and receipts retained but native proofs are generic BE
fixtures, excluded from actual target admission.

Original SPARC64 UAPI posix_types.h is included under real target compiler
with -nostdinc and exact tracked dependency roots, not the generic
timeval definition. Actual sec64/usec32/pad4, offsets 8/24, native pair
32 bytes; independent old_timeval32 remains 16-byte pair. v2 derives
the earlier BE source, specializing native get to 4-byte usec reads
and ignores input padding; native put retains signed division toward
zero, writes low32 to actual indices and explicitly zeros both padding
words. The original local aggregate initialization produces zero padding
in actual pinned SPARC64 C O0 and O2 replays; no claim of arbitrary C
compiler padding behavior. Both compat profile function bodies retain
original arithmetic and wire layout, only replacement export names.

Real SPARC64 C two actual optimized/unoptimized ELF64 references and
negative witness, independent exact LE numerical oracle with target
field normalization, pure model, two cold HIA providers and all 1300
records agree. 64 paired variations in input padding have invariant
native get results. Old generic v1 native get actually disagrees on
259 records, native put on 248; old compat get/put agree on all 586
records. 48 no-write length guards. Two full independent runs produce
byte-identical receipts.

No clock/timer/API/user pointer access, only supplied value projection;
physical SPARC64 HIA remains HOLD. This restores two quarantined target
contracts independently and requalifies both compat32 target contracts.
Historical v20 135-symbol physical link remains immutable; corrected
active replacement joint replay still pending.
