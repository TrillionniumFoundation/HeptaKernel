# Copied numeric display projection values

This isolated ordinary HIA candidate computes only two numeric display
components from explicit input values. The fixture locks source
expressions from the original statistic display and four ppm display
fields, the original field type declarations, constant definitions,
rounding macro and division helper. Original complete routines,
locking, real rate/QoS state, printing and settings are not executed.
The C adapter uses explicit local copied scalar snapshots, evaluates
those original expression fragments, and returns numeric pairs.
The scalar ABI packs whole into high32 and hundredths into low32.

The copied virtual-rate projection retains unsigned u64 multiplication
by 10000 and addition of half the original 137438 divisor, both modulo
2^64, then original unsigned32 narrowing before /100 and %100.
The ppm projection retains floor /10000 and %10000/100, without
inventing rounding or capping the supplied u32 number. Three exact
ordinary typed imported symbols belong to two pinned #442 providers;
all divisors are positive constants.

Two cold sets of three ELF objects are byte-identical and link in
opposite order with six real PLT32 relocations. Original C O0/O2/UBSan,
independent Python and both new linked sets agree on 24,423 virtual-rate
number inputs and 16,100 four-field ppm rows (64,400 scalar ppm
projections). Multiplication wrap, rounding-addition wrap, narrowing
wrap, 10000 boundary and nonzero hundredths are checked. Two actual
missing provider link failures, two compiled same-symbol wrong
arithmetic providers, independent ppm bypass for wrong div64, and a
typed import mismatch control are included.

    python tests/test_linux_blk_ioc_display_values_v1_native.py --compiler /path/compiler --original /path/upstream --build /path/build --div64-provider /path/linux_math64_div_scalar_v1.hepta --div-provider /path/linux_div_u64_scalar_v1.hepta

No real display or logs, no rate, queue, control or configuration
setting, and no device I/O or production integration.
