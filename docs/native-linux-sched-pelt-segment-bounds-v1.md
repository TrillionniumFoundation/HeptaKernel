# Normalized supplied segment bound and finite-table monotonicity

For the exact pinned original `__accumulate_pelt_segments`, let M=47742, U=1024, original integer decay D(v,p), and consider ordinary supplied p>=1, 0<=d1<=U, 0<=d3<U. The original three terms are D(d1,p), M-D(M,p)-U, and d3. The previous exact pinned decay bound shows D is nondecreasing in v and nonincreasing in p. D(M,1)=46718=M-U, so all three terms are nonnegative. Their sum is
`S(p,d1,d3) = M-U + D(d1,p)-D(M,p) + d3 <= M-U+d3 <= M-1 = 47741`.
No u32 underflow or overflow occurs in this conditional domain. The bound is tight when d3=1023 and both decay terms are zero. Monotonicity in d1 follows from D and d3 is an exact additive offset.

For the exact finite pinned table, D(M,p) first reaches zero at p=480. For all larger supplied periods D(M,p)=0 by monotonicity, and D(d1,p)=0 as d1<=M. Thus S becomes constant M-U+d3 from p=480 onward. For the remaining periods, a finite exhaustive mathematical table check enumerates all 1,025 d1 values and p=1..480, with d3=0. All 492,000 exact integer evaluations verify that S is nondecreasing in p and lies in [0,M-U]. This proves the same for all normalized d3 by additive translation and all greater p by saturation. The finite model proof transcript is separately hashed; it is not counted as actual native or original C comparisons.

A small representative actual original C/native suite executes 5,845 comparisons: all p=1..480 with five boundary/interior d1 and both d3 endpoints, large period boundaries, and random normalized cases including the range proof. Three original C builds and two cold pinned native links agree. Period zero is outside the normalized domain: actual unsigned original C and native both return 4294966273 for p=0,d1=d3=0; this deliberately verifies wrap rather than silently extending the conditional proof. Existing typed segment and decay providers are unchanged; no actual scheduler or clock is accessed or written.

Replay `tests/test_linux_sched_pelt_segment_bounds_v1_native.py --compiler <pinned> --build <empty-dir> --original <pinned-PELT-source>`.
