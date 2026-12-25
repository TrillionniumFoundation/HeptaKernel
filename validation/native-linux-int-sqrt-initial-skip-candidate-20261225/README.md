# Independent highest-base-4-power initialization; original recurrence retained
Not the previous independent Newton alternate. Original complete
two-export scalar provider and typed caller; existing v23 old objects
6784b888... and f11e920b... retained. Only two constant initial_power
definitions become calls to a private helper (no new exports).
The original 32-bit low-mask, 64-bit width, loop, step, subtract,
skip and return source bytes remain identical. The helper uses fixed
descending shifts 32,16,8,4,2, selecting the shifted word only if still
nonzero, accumulating an even count. This greedily finds the largest
even exponent not exceeding floor(log2(N)); for N=0 count=0, m=1.
Every skipped original loop iteration had y=0 and trial=m>N,
leaving N,y identical. Thus starting with this m has exactly the
same recurrence/result for every original unsigned bit pattern.
No floating point, new backend operation or actual system state.

Original v23 typed two-object pair old/new, two exact independent
object roots and forward/reverse links. Same entire two-export ABI
records; existing caller object exact. Original narrow conservative
decoder all4 strict pass, new maximum13480, raw entries11176 each.
Complete 205942 original rows (102648 32,103294 64), exact historical
typed/proof/KUnit and small exhaustive data, same original C
O0/O2/UBSan across raw and typed signatures. All four actual guard
processes old/new, 1647536 calls zero mismatch, original 16KiB+4KiB
reserve and both real guard faults; wrong-expectation mismatches2.
Missing provider, wrong type, actual new initialization mutation
15->1 vs3, and original two typed mutation witnesses detected.

Costs use full original corpus stratified by width and effective
N<=65536 versus larger N. 52,721,152 timed calls, both cold roots,
ABBA/BAAB same typed caller, equal checksums, preflight outside time.
Small32 raw/typed new/old .563–.579, small64 .254–.343.
Large32 mixed .670–1.345; large64 raw 1.032–1.123 (regression),
typed .883–.909. All original C comparisons remain slower for HIA;
small N especially, because original C already chooses effective start.
Additional exact previous 16384-row representative benchmark input
(1525 small) 4194304 timed calls: raw64 new/old .829–1.045 mixed;
typed64 .969–.985, near parity. New/C raw2.447–3.382, typed2.251–3.034.
Do not claim global speed improvement or select for production. Preserve
both positive small-domain results and observed large-domain regression.
No further tuning, no alterations to old v23 or previous Newton candidate.

Reproduce author.py ORIGINAL; run.py ROOT; representative.py ROOT.
Exact original prior test corpus, C bodies and guard sourced from the
existing immutable history.
