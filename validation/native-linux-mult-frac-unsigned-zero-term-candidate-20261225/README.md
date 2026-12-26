# Ordinary unsigned mult_frac algebraic zero-term specialization (not selected)

Exact v23 three-object closure indices29,46,33 (canonical div
2e6fe779..., original compact fraction 0d684cf8..., original copied
adapter c13b09a7...). Only the unsigned scalar changes.
Original formula is q=x/d, r=x-q*d, result wrap(q*n)+wrap(r*n)/d
with final unsigned wrap. If x<d, d>0 and q=0, r=x; if after the
first original division r=0, the remaining term is exactly zero.
Only these two algebraic cases avoid one divide. The second divisor
call is shared; two unsigned/three signed scalar PLT32 unchanged.
d=0 cannot take x<d and still traps in the original first divisor
provider; actual isolated old/new direct calls returned SIGILL -4
in both cold orders. Other three signed export source bodies
byte-identical, original adapter and division objects unchanged.
Entire candidate ABI record identical, 11 exports/9 graph PLT32.

Actual original three-object complete static gate passes on both
cold roots and link orders, old and new max16312; unchanged16384
engineering limit. All original full 169999 inputs, 135588 valid,
34411 original domain refusals unchanged, 30292 unsigned wrap-vs-ideal
differences preserved. Exact original qualification script replay
(with candidate path and equivalent renamed qprod mutant anchor only)
matches all historical nonidentity fields, including strict/wrap C
O0/O2/UBSan, six compiled mutants, eleven original UB and five
kernel-wrap nonfailure controls, exact 170069 guard rows/digest.
Actual old/new original protected stack guards both cold orders,
680276 calls zero differences, 16KiB+4KiB and both guard faults.
Actual candidate wrong small branch mutant on wrap-sensitive input
returns 1 instead of 3. No actual state, addresses or devices.

Original unsigned baseline 31210 historical rows (15682 x<d,
308 other exact r=0), 15979520 timed, old HIA/C 3.469–5.725.
Same caller and complete original unsigned corpus, ABBA/BAAB,
64 repeats with equal preflight/checksum. Additional subgroups
only split existing rows, no new inputs. 63918080 total timed:
full new/old 1.507–2.014 (regression); one-div eligible 15990
new/old .747–.881, but remaining 15220 new/old1.329–1.336.
Full new/C 3.472–4.314. The branching/dispatch cost outweighed
the regular full-corpus benefit; no global speed claim, no selection
and no further tuning. Original old graph, all checks and HOLD retained.

Reproduction: baseline.py ROOT; author.py ORIGINAL_PROVIDER;
replay.py ROOT TEMP_OUTPUT; run.py ROOT TEMP_OUTPUT/guard-rows.bin.
Only source/JSON/text evidence retained, no serialized data or object binaries.
