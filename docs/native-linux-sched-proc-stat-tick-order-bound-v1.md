# Exact supplied raw-sum to tick carry identity

The existing ordinary supplied aggregate numeric adapter and pinned #441 USER_HZ=100 conversion use T=10,000,000 as the integer conversion divisor. The original numeric order aggregates before converting. No actual CPUs, clocks, proc files or machine data are accessed.

For any lane of n supplied unsigned u64 values v_i (0<=n<=4 in this adapter), write v_i=T q_i+r_i with 0<=r_i<T, Q=2^64, and S=sum_i v_i. The copied unsigned sum is S-kQ, where k=floor(S/Q). It follows exactly that the original aggregate-before-convert result minus convert-before-aggregate is
`floor((S-kQ)/T)-sum_i q_i = floor((sum_i r_i-kQ)/T)`.
When k=0 this is the nonnegative carry from remainders. For n>0 it lies in [0,n-1], with each carry reachable; for an empty sum it is zero. Thus quantizing each input first may lose up to three tick units for four supplied groups even when there is no unsigned wrap. When k>0 the exact signed formula instead incorporates the unsigned wrap and the fact that Q is not a multiple of T; the nonwrap bound must not be extended to those values.

2,069 comparison rows exercise ten supplied lanes simultaneously (20,690 scalar identity checks, not additional independent original test rows). Every no-wrap carry for n=1..4 is observed, including maximal carry 3, and all possible positive wrap counts 1,2,3 occur (4,658 observed wrapped lane cases). All six original C raw-sum profile builds and three original C conversion builds agree with dual cold linked HIA and the independent signed exact formula. The two native provider source/object identities are unchanged and the #441 source remains external and pinned, not duplicated. These are arithmetic observations on ordinary copied values, not actual measurements or a change to original unsigned behavior.

Replay: `tests/test_linux_sched_proc_stat_tick_order_bound_v1_native.py --compiler <pin> --build <empty-dir> --times-provider-root <exact-#441-checkout> --proc-original <pin> --time-original <pin> --math-original <pin>`.
