# Anonymous derived numerical line capacity — grouped thresholds

This is a previously qualified **derived capacity** calculation on four,
five, or six supplied anonymous u64 numbers. It is not an independently
defined original Linux C capacity function. No real proc, memory
information, resources, or system state. All previous input/output
shape, read/store operations, exact-fit +1 invariant and checks are
byte-identical; only the internal decimal width implementation changes.
Values below 10^8 have width 8; other values belong to groups
[10^8,10^12), [10^12,10^16), [10^16,2^64). The width is respectively
9, 13, or 17 plus the count of the three interior decimal thresholds
crossed, identical to the original sequential power-of-ten loop.

Before actual standalone calls, both cold old/new independent
compiled capacity objects pass the unchanged strict decoder.
Old SP2480 / engineering11560; new SP3008 / 13144. The exact prior
complete seven-object formatter+capacity graph, rebuilt with old and
new capacities in both link orders, is rejected for the already
unapproved jae/jbe opcodes. It is not executed, not reduced to
a smaller graph, and not accepted. Existing historical native
formatter results remain historical.

All 1,005 original capacity profile rows, 195 width-slot classes and
4,020 original formatter capacity cases (three actual original C
profiles; 12,060 comparisons) reproduce the full historical digest.
Old qualified isolated capacity 1,005 calls/new two cold images
2,010 calls. All 24 repeated no-write shape refusals and two
strict-first negative mutants pass. Both old/new independent actual
16KiB host stack images (four total) retain 4KiB caller reserve,
36 calls and two stack guard faults each.

Full 1,005-row identical caller cost: 16 fresh ABBA/BAAB processes,
1,286,400 checked calls. Old/new hot paired medians 977.69/772.50
ns/call, about 1.27x faster (21.0% lower). The separately labelled
C **derived numerical oracle** (not a Linux original capacity function)
60.20 vs new 770.31 ns/call, new remains 12.80x slower. The C baseline
assumes legal domain; native validation stays unchanged. First timing
window comprises 16 sweeps in a fresh process, not a physical cache
flush. No complete formatter cost or modern adoption claim.
