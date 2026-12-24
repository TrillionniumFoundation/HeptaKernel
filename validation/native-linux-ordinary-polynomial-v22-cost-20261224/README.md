# Ordinary polynomial v22 cost vs original v15 (negative performance result)

Use the exact historical ordinary numerical 103699-row guard corpus
and the exact original v15 and qualified v22 ordinary library ELFs. The
full caller has identical data copying, status/value/output/input
canary checks for each arm. Only valid original-C-defined rows (97925)
are passed to actual original GCC O2 C; none of the undefined or malformed
rows are evaluated by C. C is built from the locked original source.
Actual 10 rotated timed rounds, initial warmups retained separately,
one process with independent explicit local library handles, no CPU
pin or concurrency isolation.

All 9,044,210 timed and 904,421 warmup ordinary consumer calls agree
exactly with the original expected data; wrong expected row exits1.
Median full corpus old standalone205.27ms vs new360.61ms (1.757x),
old linked230.07ms vs new347.02ms (1.508x).
Defined only old standalone191.86ms vs new346.91ms (1.808x),
old linked215.11ms vs new350.68ms (1.630x).
Actual original GCC O2 C median10.66ms with the same copied-input/check
consumer on only defined rows.

The final conservative stack qualification is a real improvement in
the bounded ordinary host-call gate, achieved at a measured cost on
this profile; not a speedup, benchmark victory, production integration
or actual kernel throughput result. Warmup/rows/raw run ordering,
min/max and medians retained. Timing includes caller copy/check overhead
and other Dot concurrency; no cross-machine conclusion. First harness
compile was refused due -Werror misleading indentation; braces corrected,
warnings still errors. No measurement removed or selectively filtered
other than explicitly predesignated warmup.

The exact raw corpus is reproducible by the original polynomial
candidate runner, or archived in the local hash-verified test corpus
archive. Do not use a different corpus or change the original gate to
make the revised result appear faster.
