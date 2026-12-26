# Copied window extrema: missing epoch information

This test concerns hypothetical supplied mathematical sample histories only.
It does not observe a real clock, timer, scheduler, process, or kernel object.
The already-qualified native copied-value HIA implementation and original C
source stay unchanged.

Let M = 2^32, 1 <= W < M, 1 <= d <= W. Starting at sample (s, a),
append the worse extremum sample (s+d,b): a<b for min and a>b for max.
The exact finite-window answer at s+d retains a. But in the alternative
history the latter sample is at s+d+kM, k a positive integer. The first
sample is no longer in the window; the exact answer is b. Both histories
produce the same two raw u32 timestamp words, same values, and same
window W. Thus any deterministic computation receiving only those words
must produce the same result on the two histories. It cannot always return
the exact finite-window extremum for both. This information-theoretic
boundary holds even for two samples, independently of the Linux filter's
approximation. No-alias information is necessary, not sufficient for an
exact extrema algorithm. This proof does not imply a defect in Linux's
intended modular time contract.

The test constructs 5,040 rows in 13 window sizes, two directions,
five supplied starts, several values, and one, two, or seven unobserved
cycles. 3,960 pairs have distinct exact answers, the 1,080 negative-control
pairs have d>W and the same exact answer, and 2,016 cross raw wrap in
the short history. The original C and native match the modeled modular
behavior for all rows. In those rows where exact values differ, the
short-history value is returned. All raw words are legitimate u32
arguments; no new rejection is proposed. Counts describe paired synthetic
rows, not 10,080 independent native comparisons.

One unchanged complete source and one ordinary native object are frozen
in the original receipt, verified against pinned whole upstream files.
Two independent native builds and linked images agree byte-for-byte.
Original C O0, O2, and UBSan agree with both native imports and the
independent raw-step model. Historical arithmetic lag proofs are scoped
to no-alias supplied streams and do not claim an unconditional window
bound. No test changes the original or default path; production is HOLD.
