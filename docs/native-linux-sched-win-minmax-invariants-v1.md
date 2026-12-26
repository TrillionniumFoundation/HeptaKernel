# Mathematical one-sided window-stat invariant and scaled witnesses
 
This concerns the supplied mathematical three-sample filter, not original
kernel integration, permission/state or a universal HIA correctness proof.
The exact original source and native object from the prior two receipts
remain unchanged.
 
## Assumptions and invariant
 
Let the supplied unwrapped sample times be nondecreasing integers
(T_j), with raw timestamp (t_j=T_j\bmod 2^{32}), values in u32, and
window (0\le W<2^{32}). Initialize all three stored pairs to the first
actual sample. Assume at each update every compared previous retained
sample has a true elapsed duration less than (2^{32}) (no whole-cycle
alias). Thus each original unsigned u32 timestamp difference equals
the true nonnegative elapsed duration. The exact mathematical window
contains all seen samples with (T_j-T_i\le W), including ties.
 
**Invariant after each update:** the three stored pairs are actual seen
samples, their unwrapped times are ordered (T_0\le T_1\le T_2), and
their values ordered (v_0\le v_1\le v_2) in min mode (reverse for max).
Every stored sample is within the current window. Notably the returned
value is a member of the exact window; the approximate min is therefore
never below the exact min, and the approximate max is never above the
exact max, under these assumptions.
 
Proof by induction (min mode; max reverses inequalities). Initialization
and reset copy one current pair into all slots. Without reset, the new
value exceeds slot 0 and slot 2's elapsed duration is within the window.
The second/third updates either put the current pair into both slots 1/2,
or just slot 2, or keep them. Comparisons guarantee sorted values in
every case; appending the current pair preserves chronological order.
After the second/third selection the current value is at least slot 2's
value. If the first slot is expired, shifting once and then at most once
more retains chronological/value order and reaches a fresh oldest pair
because the pre-shift third slot is fresh. If the first slot is not
expired, every later slot is fresh. Quarter-window replacement of both
later slots by the new pair keeps the old best; half-window replacement
of the last slot preserves order since the current value is at least
the second slot after selection. All operations only copy previous or
current actual pairs, so the membership and one-sided bound follow.
This does not prove a small absolute approximation error or exactness.
 
An affine map (v\mapsto k v+b), positive integral (k), with every
transformed value fitting u32, preserves all order/equality comparisons.
All time conditions are unchanged. The filter branches identically,
retaining identical timestamps, and returns transformed retained values;
the exact retained-window extrema also transform. Thus any positive
gap in a witness scales by (k) on the transformed supplied stream.
 
## Actual ordinary native replay
 
132 coherent streams and 4,016 actual serial state-feedback steps
(including 2,146 wrapped timestamp steps), the original C O0/O2/UBSan,
independent Python and two actual native linked builds all agree.
Both ordering invariants, exact-window membership of **all three**
retained samples and one-sided bounds hold in this finite corpus.
25 observed approximation-difference steps.
 
Two previous examples amplified without u32 overflow:
- Min: scale 46,684,427, shift 11; result 1,587,270,529
  versus exact 1,540,586,102, gap 46,684,427.
- Max: scale 48,806,446, shift 47; result 3,855,709,281
  versus exact 4,099,741,511, gap 244,032,230.
 
Original C and HIA agree even on these large approximation gaps; the
dedicated replay checks the whole affine output relation, not merely
the final values. This is not a global bound or deployment claim.
Provider/source and earlier receipt identities unchanged, both cold
objects/shared libraries identical and fixture-only replay agrees
except provenance. No actual scheduler/kernel operation.
 
```
python3 tests/test_linux_sched_win_minmax_invariants_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/win-minmax
```
