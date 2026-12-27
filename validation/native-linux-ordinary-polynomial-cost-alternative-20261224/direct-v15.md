# Direct v15 versus v23: remaining ordinary performance deficit

Independent direct same-process and same-window 20 rotated rounds using
exact historic v15 and qualified v23 objects and the same 103699/97925
ordinary copied-value corpus. 18,088,420 positive timed calls and warmup
rows all status/value/canary/no-write identical. No inference by multiplying
benchmarks from separate windows.

Full standalone median v15 198.53ms, v23 262.96ms (ratio1.32457).
Full linked v15 219.72ms, v23 262.42ms (1.19431).
Defined-only standalone v15 219.47ms, v23 279.57ms (1.27383).
Defined-only linked v15 229.03ms, v23 293.02ms (1.27941).
Actual original GCC O2 median12.25ms for defined-only same caller.
The v23 optimization reduces v22 cost yet remains measurably slower
than v15 and substantially slower than original compiled C on this
host profile. This is a real bounded ordinary library tradeoff, not
a kernel performance claim. No CPU pin or concurrency isolation.
