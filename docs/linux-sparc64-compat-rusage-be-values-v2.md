# Corrected actual SPARC64 legacy timeval rusage v2

This replaces one quarantined target value qualification; it does not add
another distinct target contract. The prior v1 source and its receipt
remain an immutable generic-BE fixture and are not admitted for the
SPARC64 target. Actual original target posix_types.h is included under
SPARC64 compiler -nostdinc with exact original generic dependencies and
the generic __kernel_old_timeval definition removed, as real Linux does.
The C harness asserts sec64, usec32, 16-byte record, usec offsets 8/24
and 4-byte trailing padding. The original copied projection is unchanged
up to the external copy boundary.

v2 copies actual significant bytes of those two usec fields rather than
their padding; other signed long narrowing retains low32 BE word.
The previously validated generic numerical chain is still an independent
oracle after explicit target-field normalization, not a target wire
oracle. Actual C O0/O2/negative, independent canonical chain and two
cold native HIA providers match all 691 records. 64 pairs independently
change both input padding words, with no correct output change; the old
v1 fixture differs between every pair and gives 305 actual target
mismatches among 691. 12 exact no-write invalid-length guards. Two full
independent cold receipts byte-identical. Target HIA execution remains
x86-64 only; no usage observation, task lookup, API or real user memory.

One corrected target qualification restored independently; current
physical v20 historical 135 unchanged (three quarantined target names),
133 independently qualified including v2 replacement, two native
itimerval target contracts remain HOLD pending corrected actual-header
replay and subsequent active linked replacement.
