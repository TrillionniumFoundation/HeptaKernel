# Weighted CPU time and fair selection in HIA

The [numeric component](../src/task_fair_vruntime_v1.hepta) uses the
40 integer weights of Linux's `sched_prio_to_weight` table. It charges
execution time, preserves fractional virtual time, projects the result
onto an integer and selects the runnable row with the smallest exact
virtual time. All inputs and outputs are ordinary user-space values.

The existing [CPU-time adjustment](native-task-cputime-values.md)
splits execution time into user and system time. The [policy](disk-init-scheduler-policy.md)
and [attribute](disk-init-scheduler-attr.md) code records nice and slice
settings. The [CPU profile](disk-init-scheduler-cpu.md) supplies interval
and affinity operations. None of these paths is changed by this component.

## Reference and scope

The source references at Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` are the
[weight table](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/core.c)
and [fair-class calculations](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/fair.c).
The arithmetic here implements the mathematical ratio `1024 / weight`
with exact carried fractions. Linux's fixed-point approximations can
produce different integer values. This minimum-virtual-time policy
does not implement Linux EEVDF eligibility, lag, deadlines, slice policy,
task groups, CPU migration or runnable-state transitions. The tests use
an independent mathematical model and make no comparison with a running
Linux scheduler.

## Records and ABI

A row occupies 40 bytes. Fields are little-endian 64-bit integers.
A negative nice value uses its signed two's-complement bit pattern across
all 64 bits. The other fields are unsigned. Virtual time is relative to
a caller-chosen common origin.

| Offset | Meaning | Valid values |
| --- | --- | --- |
| 0 | Runnable | 0 or 1 |
| 8 | Nice | −20 through +19 |
| 16 | Actual CPU time in ns | 0 through 2^64 − 1 |
| 24 | Whole virtual time in ns | 0 through 2^64 − 1 |
| 32 | Fractional numerator | 0 through weight − 1 |

The exact score is the whole part plus the fractional numerator divided
by the current weight. Keep the nice value fixed while accumulating.
Changing a weight requires caller-side conversion of the denominator.
Simply replacing the nice field can change the score.

The disjoint compiler lowers each `readbuf` and `mutbuf` to a pointer
and byte length. The caller supplies live, disjoint buffers with stable
input for the duration of the call. The component owns no global state.

| Function | Inputs in order | Result |
| --- | --- | --- |
| `native_fair_weight_v1` | Nice bit pattern | Weight, or 0 for invalid nice |
| `native_fair_charge_v1` | One input row, elapsed CPU ns, one output row | 1 on success, 0 on refusal |
| `native_fair_round_v1` | One input row, mode, 8-byte output | 1 on success, 0 on refusal |
| `native_fair_pick_v1` | Array of 1 to 64 rows, zero-based starting cursor | One-based chosen row, 0 for no runnable row, UINT64_MAX for invalid input |

Charging requires a runnable row. Zero elapsed time is valid. Rounding
accepts either runnable value. Mode 0 floors, 1 takes the ceiling and 2
rounds to nearest with exact ties going to the even integer. Projection
does not alter the accounting state. Refused charge and round operations
preserve the output bytes. A malformed row invalidates the entire array,
including when the row is blocked.

## Arithmetic and ties

For a charge of `delta` ns at weight `w`, first divide `delta` into
quotient `q` and remainder `r` by `w`. The new whole part increases by
`1024*q + floor((1024*r + carry)/w)`. The new numerator is
`(1024*r + carry) mod w`. Keeping this numerator makes the final score
independent of how the charge was split across calls.

The quotient must be at most `2^54 − 1`. Since both `r` and the old
numerator are below `w`, the smaller quotient is at most 1023. The
combined increment therefore fits a 64-bit word without forming the
full product `delta * 1024`. CPU-time addition, whole virtual time
addition and upward rounding each reject overflow. A maximum whole
part can still hold a nonzero numerator. Upward projection can fail in
that case.

Selection compares whole parts first. For a tie, cross products compare
the exact fractions. Both products are below `88761²`, so they fit in
64 bits. Equal scores keep the first runnable row in circular order
starting at the cursor. Passing the last one-based result modulo the
row count as the next cursor rotates equal-score ties.

## Validation

The [host test](../tests/test_task_fair_vruntime.py) compiles the HIA
twice and compares the native object bytes, links the object locally and
calls all four exports. It uses Python arbitrary-precision integers,
`divmod` and `Fraction` to check results. It exercises all weights,
integer limits, invalid lengths and rows, all 64 cursor positions,
fractional ties, uneven denominators, unchanged input and surrounding
bytes. Two runs reproduced the same report. Each run checked 57,938
native calls including 3,840 comparisons of split and combined charges.

In the following fixed simulations, each decision charges one nanosecond
to the selected row. The final virtual times within each group agree.

| Nice values | CPU ns by row | Final virtual ns per row |
| --- | --- | --- |
| −5, 0, 5 | 6242, 2048, 670 | 2048 |
| 17, 18, 19 | 69, 54, 45 | 3072 |
| 10, 10, 10, 10 | 220, 220, 220, 220 | 2048 |

~~~sh
python3 -IB tests/test_task_fair_vruntime.py --compiler "$DISJOINT" \
    --check-report validation/task-fair-vruntime-20261226/summary.json
~~~
