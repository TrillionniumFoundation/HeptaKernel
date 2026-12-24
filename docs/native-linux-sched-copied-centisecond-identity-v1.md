# Exact cross-provider centisecond identity on supplied normalized values

Two independently qualified original copied numerical operations use the same centisecond divisor in their fixed ordinary LP64 profile: the original uptime-field arithmetic uses 1,000,000,000 ns per second and floors the fractional remainder by 10,000,000; #441 nsec_to_clock_t at USER_HZ=100 divides the scalar supplied nanoseconds by 10,000,000.

For any explicitly supplied u64 nanosecond value v, write v=1,000,000,000 s+r with 0<=r<1,000,000,000. Since 1,000,000,000=100*10,000,000, the exact identity is
`floor(v/10,000,000)=100s+floor(r/10,000,000)`.
All quantities fit unsigned 64-bit integers. It therefore separately checks the two original copied field lanes (whole seconds and fractional hundredths) against the existing independent original tick provider for the same normalized input. This holds both for the supplied idle scalar argument and a supplied normalized uptime pair representing that scalar; it is not an assertion about actual clock or idle accounting.

The normalized pair assumption matters. The original copied uptime display casts signed seconds to unsigned long. The supplied bit pattern of -1 seconds (2^64-1) with nanoseconds zero gives original unsigned display fields (2^64-1,0); if one instead constructs a wrapped scalar total nanoseconds, independent tick conversion gives 1844674407270. They are not equivalent; the copied original bit-level behavior is preserved, not normalized away.

2,953 actual original C and ordinary dual cold native comparison rows include 2,952 normalized equivalences (all fractional hundredth boundaries under three whole-second profiles, scalar extremes and seeded values) and one directed outside-normalized pair witness. Three C variants of each pinned original operation and three exact previously qualified native object identities agree. No original source change, no actual clock, CPU, uptime query, filesystem or system state.

Replay `tests/test_linux_sched_copied_centisecond_identity_v1_native.py --compiler <pin> --build <empty-dir> --times-provider-root <exact-#441-checkout> --proc-original <pin> --time-original <pinned-tree> --uptime-time-original <pin> --math-original <pin>`.
