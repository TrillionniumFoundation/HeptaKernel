# Copied Gregorian day ordinal (experimental)

The input is a copied signed 64-bit day ordinal from 1970-01-01, represented
as a u64 bit pattern. The admitted magnitude is at most 106751991167300 days,
so a synthetic original-C input day*86400 fits signed 64-bit. Modes 0,1,2,3,4
return validity, year-minus-1900 bit pattern, zero-based month, day-of-month,
and zero-based day-of-year respectively. Invalid ordinal or selector returns
zero. No actual time, clock, timezone, offset, scheduling, timer, system
configuration, or live state is accessed; these are pure numeric fields.

This deliberately covers only the date fields of the original
time64_to_tm arithmetic, not its complete time/offset/weekday contract.
The exact original C body is compiled LP64 with UBSan, using mechanical
arithmetic support for the integer division, remainder and word-split
helpers. Its result is compared with actual x86-64 HIA, an independent
Euclidean Gregorian civil-calendar model and Python date where representable.
The fixed #442 typed unsigned division provider is imported, not duplicated.
The receipt records the exact source/tool identities, actual graph, negative
controls and protected host stack. Existing mktime64 remains unchanged.
No production or whole-kernel acceptance is implied.

Reproduce with tests/linux_calendar_day_values_v1_run.py --help and the pinned
compiler, upstream-source directory and new output directory.
