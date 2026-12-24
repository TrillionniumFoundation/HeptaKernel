# Complete copied calendar field route (experimental, stack HOLD)

Modes 0..8 return validity, year-minus-1900, month, day-of-month,
day-of-year, hour, minute, second and weekday respectively for explicitly
supplied signed 64-bit seconds and signed low-32-bit offset bit patterns.
Other selectors return zero. There is no system time, timer, timezone,
configuration, live state or implicit input. This is a scalar field graph
rather than an original struct-writing API.

The route uses the pinned subday provider and a new date v2 provider. The
latter differs from date v1 only in its exported name and admission bounds.
For all possible input bits the normalized day range is exactly
[-106751991192156, 106751991192155] by floor division of the mathematical
sum of the extreme signed i64 and signed i32 values by 86400. Actual
extremal tests confirm both endpoints and reject one step outside.
The prior date v1 exact machine object is retained in the independent
qualification graph; overlapping values and the newly admitted date fields
are checked separately. The exact original LP64 C time64_to_tm body and
independent Gregorian math check every output field of the route.

The fixed division, old date and subday machine objects are verified;
all five objects are actually admitted by the original typed graph gate.
Actual compiled mutants, gate refusal and guarded 16KiB host thread are
recorded in the receipt. **Whole composed conservative 17,728-byte stack
exceeds the unchanged 16,384-byte limit: HOLD.** The separate providers
pass their individual bounds; actual protected host stack does not override
the conservative composed gate. There is no production, kernel caller
or privilege-path adoption.
