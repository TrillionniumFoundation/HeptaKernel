# Retaining weighted lag across sleep and wake

The [sleep and wake functions](../src/task_fair_lag_v1.inc.hepta) are
pure numerical operations over ordinary arrays. Their [composer](../tools/compose_task_fair_lag.py)
reuses the verified weighted-mean code from [eligibility and deadline
selection](task-fair-eligible.md). The reference scope there applies
here too. The local Linux header describes a signed virtual lag and
a scheduling slice. Here the stored quantity is a bounded, signed
**weight times virtual lag** with its own rounding rule. The tests
compare it to a mathematical model. No Linux scheduler run, kernel
integration or complete EEVDF compatibility is asserted.

## Records and calls

The caller supplies the same 1 to 64 rows of 48 bytes each as the
eligible selector. All fields are little-endian u64 values, with nice
encoded across all 64 bits. The input buffers must remain stable
and separate from the destination. Both calls return 1 on success
or 0 on refusal, leaving the output unchanged on refusal.

1. Call `native_fair_sleep_v1(table, slot, slice_ns, saved)` on a
   runnable row. The slot is zero based and the full slice must be
   at least the remaining request and at most 100,000,000 ns. Copy
   the first 48 bytes of the 88-byte result into that slot to block it.
2. Other rows can run, leave or join while the task sleeps. The
   eligible selector excludes the blocked row from its mean and
   candidate mask.
3. Call `native_fair_wake_v1(table, saved, row)` with the current
   queue. The sleeping row must still match the saved bytes in
   the original slot. Replace it with the returned 48-byte runnable
   row. The virtual start changes, preserving the remaining CPU
   request. The next selection uses its new virtual deadline.

The caller owns both arrays and maintains stable slot identities. The
functions compare numeric values only. If a replacement task has
identical fields in the same slot, the functions cannot distinguish it.

| Saved bytes | Meaning |
| --- | --- |
| 0–47 | Original row with runnable flag cleared |
| 48–55 | Zero-based slot |
| 56–63 | Full slice in ns |
| 64–71 | 0 neutral, 1 service credit, 2 service debt |
| 72–79 | Absolute bounded weighted lag |
| 80–87 | 1 if the magnitude was clipped, otherwise 0 |

## Preservation rule

Let `A` be the exact runnable weighted mean before sleeping, `V`
the task's virtual score and `w` its weight. Save the integer part of
`w*(A-V)`, truncating toward zero. Positive values indicate service
credit and negative values indicate debt. Clamp the magnitude to
`1024 * max(2*slice_ns, 1000000)`. The 1 ms floor is a model parameter.
The implementation keeps sign and magnitude separate to avoid signed
overflow.

On wake, let `B` and `W` be the current mean and total weight of all
other runnable tasks. With saved signed lag `L`, the exact desired
placement in weighted units is

```text
T = w*B - L*(W+w)/W
```

The factor accounts for how inserting the task changes the mean. For
a credit or zero lag, round T down. For a debt, round T up. Divide the
integer placement by w to obtain the new virtual whole part and carry.
The resulting weighted lag differs from L by less than one weighted
unit. The error points away from zero, so truncating the new lag
toward zero recovers exactly L. If there are no runnable peers, a
single task necessarily has zero lag. The first task retains its
previous virtual score in that case.

The implementation never forms `w*B` at a large absolute origin. It
separates the integer and fractional mean before scaling. The largest
possible total weight is 5,680,704, and the bounded lag magnitude is
at most 204,800,000,000. Their product plus the fractional correction
is below 2^61. Queue validation enforces a whole-part spread strictly
below 2^40 both before and after wake. Placement below zero, whole
part overflow and unrepresentable CPU or virtual completion times
are refused.

## Reproduction and coverage

The [host test](../tests/test_task_fair_lag.py) uses Python fractions
on absolute scores to obtain T directly. It recomputes the mean after
insertion and checks the conservation bound independently. Two runs
reproduced the same report. Each run included 734 credits, 711 debts,
139 neutral cases, 576 clipped magnitudes, 1,547 wakes into nonempty
queues, 32 empty-queue wakes, 17 sleep refusals and 1,184 wake refusals.
Other tests exercised all queue lengths, changes to runnable peers,
both placement bounds, equal and unequal nice weights, row changes,
and a maximum common origin.

Three simulations use the native charge and eligibility functions
for every decision. The following counts are actual CPU nanoseconds
during a full weighted service cycle on either side of a wake.

| Nice values | While one row sleeps | After waking |
| --- | --- | --- |
| −5, 0, 5 | 0, 1024, 335 | 3121, 1024, 335 |
| 17, 18, 19 | 23, 0, 15 | 23, 18, 15 |
| 10, 10, 10, 10 | 110, 110, 110, 0 | 110, 110, 110, 110 |

~~~sh
python3 -IB tests/test_task_fair_lag.py --compiler "$DISJOINT" \
    --check-report validation/task-fair-lag-20261226/summary.json
~~~
