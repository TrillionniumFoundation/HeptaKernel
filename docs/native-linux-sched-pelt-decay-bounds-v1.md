# Exact fixed-table PELT decay inequalities and composition witnesses

This is a mathematical property of the pinned original `decay_load` on ordinary supplied u64 values, not a claim about live scheduling. Set Q=2^32, n=32k+r, 0<=r<32, w=floor(v/2^k). For n<=2016 the original function computes `D(v,n)=floor(w T_r/Q)`, with the exact pinned 32-entry integer table T; greater n returns zero.

All 32 table entries independently satisfy `T_r <= Q*2^(-r/32) <= T_r+2` by the exact integer comparisons `T_r^32*2^r <= Q^32 <= (T_r+2)^32*2^r`. Thirteen entries have error at most one integer table unit, nineteen require the bound of two. No approximation or floating tolerance is used. Consequently, with the mathematical ideal I=v*2^(-n/32), `0<=I-D(v,n)<2+2w/Q` for n<=2016: the shift discards less than one, coefficient quantization contributes at most 2w/Q, and the last floor discards less than one. For n>2016 the ideal is already less than two for any u64 input and the original returns zero. The actual original effective zero cutoff is 2016 itself: w<=1 and T_0=Q-1, so the last multiplication truncates to zero. In contrast D(2^64-1,2015)=1.

The mapping is nondecreasing in v for fixed n and nonincreasing in n for fixed v. Within each 32-period block the table is nonincreasing. At a block boundary with prior shifted integer w, the next shifted integer is floor(w/2), and the exact table satisfies 2T_31>=T_0; hence floor(w/2)T_0<=wT_31. Taking floors preserves the boundary ordering. The table's strict T_0<Q also means D(v,0)=v-ceil(v/Q), not the identity for positive supplied v.

There is no exact semigroup identity or fixed comparison direction between D(D(v,n),m) and D(v,n+m): actual original C and native HIA give (v,n,m)=(2,1,1): serial 0, direct 1, and (100,33,63): serial 12, direct 11. The cause is the fixed table and intermediate integer truncation, not a live scheduling effect.

8,503 counted actual original C and dual cold native comparisons against the independent integer model, including full period sweeps, 1,024 monotonic-value pairs, 132 composition triples (129 serial smaller, three larger), exact effective cutoff and zero-period witnesses, and direct exact integer-power bounds. The existing pinned typed decay provider is unchanged. These finite comparisons are not unique Linux coverage or a new runtime replacement; no actual scheduler, clock, or system state is accessed.

Replay: `tests/test_linux_sched_pelt_decay_bounds_v1_native.py --compiler <pinned> --build <empty-dir> --original <pinned-PELT-source>`.
