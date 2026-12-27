# Ordinary unsigned 128/64 division: two rejected static alternatives
Both candidate source structures are **HOLD**, not admitted algorithms.
No candidate function, mutant, guarded call or candidate timing was
executed. No change to compiler, stack limit, original graph or production.

Exact ordinary v23 two-object graph indices 82 and 83, provider object
c43a7b044... and unchanged caller object d65104f2..., both pinned cold
archives. Original admitted graph maximum conservative 15304 passes.
Existing generic wide loop runs 64 restoring bit steps. Proposed
algorithm would normalize divisor to top-bit-set, shift both numerator
words correspondingly, split divisor into two base2^32 digits; for each
of two quotient digits estimate hi/d1, correct downward when q>=base or
q*d0 exceeds base*rhat+digit (the latter tested only within u64 bounds).
Keep all original d=0 arithmetic, fit, high product, narrow and overflow
cases untouched; quotient should be reconstructed from two digit
remainders. The second attempt fuses normalization and both digit
stages into a single state machine with exactly the same comparison
and correction intent. This derivation is not execution evidence;
neither candidate was functionally qualified after static rejection.

Actual compile and link only, two independent cold source/object builds
and both orders. Equal old and candidate export ABI bytes. First
candidate 90a8ba06...: generic14680/fit9976 pass; direct16696 and
copied adapter19336 exceed unchanged16384. Single fused structure
68553161...: generic14344/direct16360/fit9976 pass, copied adapter19000
still exceeds unchanged16384. No further attempts. The actual strict
decoder reports these failed entries in both cold orders. Source and
static evidence preserved, zero new candidate calls.

Original admitted path independently replayed exact original 76014
generic value corpus, 52623 x86 defined, 23391 generic overflow
sentinels, all original profiles and six compiled mutation controls,
original UB/fault controls, 152095 original guard rows/digest and old
replay JSON byte-identical. Actual guard replay old graph both orders,
304190 caller-buffer calls zero mismatch, original 16KiB+4KiB reserve,
both guard faults, 23458 no-write per process. Baseline guard compiler
initially omitted the historical ENTRY macro (link error); correction
sets the exact old symbol and no guard or source alteration.

Existing admitted old scalar original C cost only: generic O2 all
76014 nonzero-divisor rows; x86 O2 only original 52623 representable
rows (no invalid x86 arithmetic). Same four-argument typed caller,
ABBA/BAAB, sixteen repetitions, untimed preflight and equal checksum.
16,465,536 timed calls; old HIA / generic C 34.89–50.26x,
old HIA / x86-defined C 204.71–213.85x. No claimed speed for either
rejected candidate, performance gap and original full-Linux HOLD retained.
Ordinary explicit unsigned numerical values only, no actual addresses,
device, system, privileged state or kernel.
