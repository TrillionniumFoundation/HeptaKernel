# Supplied serial window-statistics replay and approximation witnesses
 
The already-qualified copied Linux three-sample window filter is used
without source/object changes. Each step feeds previous **actual returned
native copied samples** into the next ordinary ABI call, with separate
actual original-C states (O0/O2/O1+UBSan) and an independent integer
model. No real clock, network, task or kernel state exists in this test.
 
Exact finite small domain: both min/max; window 0–3; four measurements
from {0,1,2}; three supplied timestamp increments from {0,1}; initial
time near u32 wrap. Exhaustively replayed 5,184 streams / 15,552 updates,
all original C/Python/both cold native states agree, zero differences
versus a separate exact retained-window reference on **this finite
domain only**. Then replay two longer directed approximation witnesses,
24 more updates. Total 5,186 streams, 15,576 updates, 672 timestamps
past raw u32 wrap relative to initial point. Every result is an actual
value/time pair still within the supplied mathematical window; min values
are no lower, max values no higher than exact in the observed corpus.
 
The original filter is approximate, and two exact counterexamples are
retained as full input histories: min, window 16, at time 19 it returns
34 rather than exact 33; max, window 32, at time 53 it returns 79 rather
than exact 84. Maximum observed gap in this finite corpus is 5, not a
global approximation bound or proof. Native and original C agree on
both witnesses. Exact immutable original receipt and source/object
identities, two cold shared images equal, fixture-only replay agrees
except provenance. Historical sample overlap explicit. No actual kernel
replacement, live scheduling, or real network operation.
 
```
python3 tests/test_linux_sched_win_minmax_serial_v1_native.py \
  --compiler /qualified/disjoint/compiler --build /new/isolated/directory \
  --original /retained/win-minmax
```
