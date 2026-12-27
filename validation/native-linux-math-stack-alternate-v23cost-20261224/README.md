# Ordinary math v23cost two-pass polynomial alternative

Preserve immutable v22 final and its negative benchmark. Only the two
64-bit ordinary polynomial packet alternative objects change in this
new independently evaluated pack. No production caller is changed.
The 221 exported signatures and all original scalar provider objects
remain. Overall 92 objects, 51 alternate/41 exact original.

Both polynomial entries improve conservative raw4080=>3984
(16360=>16072; 312-byte margin to same unchanged 16KiB gate).
All221 ordinary conservative entries still pass, maximum raw4080 at
other unchanged entries. Original v22 three arithmetic passes become
two: the first validates every term's original signed arithmetic,
including leftover division, from the immutable supplied packet.
The second both checks accumulated sum and final division, then
computes and writes exactly once after all shape/term/sum/division
conditions pass. No error path writes output. The explicitly linked
variant retains canonical signed divider two actual PLT32 calls,
one fewer than v22; all old source and typed history retained.

The original 97925 C-defined/5689 undefined rows and all malformed
or precedence witnesses replayed across ten native arms including
both original and exact v22 baselines plus new cold forward/reverse,
original GCC O0/O2/UBSan, unchanged transcript
fdf59db8cdb1f18d0776a2625bbcc582aead07df3d19131ef655c57ee19fbf90.
Ten original UBSan negative controls, 85 malformed rows, eleven actual
compiled mutants, exact canonical divisor missing/type rejection.
Both new ordinary entries retain actual 16KiB+4KiB double-guard C
103699 rows x forward/reverse/original = 622194 positive calls zero
difference, wrong expectation detects one row per entry. All existing
221 C ABI imports and actual probe corpus pass.

New cost measurement directly compares exact v22 and v23 identical
caller/corpus in one process; warmups then 20 rotated, position-balanced
rounds, 18,088,420 timed calls all value/canary/no-write equal.
Full 103699-row caller: standalone v22 424.78ms vs v23 309.35ms
median, ratio0.7283; linked433.98ms vs313.83ms, ratio0.7231.
Defined 97925-row caller: standalone407.05ms vs304.66ms ratio0.7485,
linked412.33ms vs307.78ms ratio0.7464. Original GCC O2 C on only
defined rows remains much faster, median13.74ms. This measured
~25–28% reduction versus v22 still does not establish actual kernel
throughput or a speed advantage over original C. The earlier v15 vs
v22 benchmark is a separate time window; do not multiply ratios to
infer a direct v15 vs v23 comparison.

A harmless two-result numerical type fixture was actually rejected by
the existing compiler (exit2, zero output); no compiler change or
invented multi-return feature. The first two-pass candidate also had
a duplicate SSA local rejected, corrected name only; selected actual
objects were independently compiled twice and re-linked in both orders.
Ordinary numerical packet and user-space host constraints only.
