Single ordinary Euclidean alternative, no actual kernel state or dispatcher.
The exact old binary 32 wrapper is byte-identical (mask each u64 to 32bits).
For nonzero y, gcd(x,y)=gcd(y,x mod y) by the divisibility equivalence
x=q*y+r. Remainder is strictly less than y, so the loop terminates and
never executes checked remainder with a zero divisor. A zero second
operand returns x, and a zero first operand reaches (y,0), including
gcd(0,0)=0. No signed arithmetic. Every two nonterminal reductions
halve the larger positive remainder, yielding a finite bound (at most
130 ordinary iterations for 64 bits, including initial ordering).
No original FFS dependency is needed in this independent algorithm.
The previous binary, fallback and FFS objects and typed link tests
are preserved, not modified.

Two independently built objects and DSOs identical; original decoder
conservative limits: 32 raw1584 ->8872, 64 raw880 ->6760, both <=16384.
Original 36352 row digest exact, both widths, actual C binary/fallback
O0/O2/UBSan, old exact v23 cold archives and new two cold libraries
on original 16KiB+4KiB guarded host stacks. Complete 8-bit pair domain
65536 additionally tested per cold; one actual compiled valid-input
mutant detected. Supplement replays original 7320 i386 rows with true
ELF32 C binary and fallback profiles O0/O2 and wrong-result exit1,
plus the 1282 original proof rows on both x86-64 native candidates.
No claim of native i386 HIA execution.

Paired C and old HIA cost 18,612,224 actual timed calls, same original
36352 pairs and checksum, 16 repeats per process, ABBA and BAAB,
warm-up excluded equally. New/old 32 0.04396–0.04624; 64 0.03639–0.04514.
New/C O2 32 0.85380–0.95895; 64 0.84862–0.90965. These are local
observations not general performance guarantees. No production selection,
no alteration to the v23 graph or original fallback/FFS provider.
Reproduce: python run.py ROOT, then python supplement.py ROOT.
Actual .hia.abi export records byte-identical for both symbols; old
three records (one FFS import), new two. Reproduce python abi.py ROOT.
