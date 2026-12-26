# Weighted eligibility and virtual deadlines in HIA

This user-space [selector](../src/task_fair_eligible_v1.inc.hepta)
chooses the earliest virtual deadline among tasks whose virtual time
is at or below the runnable set's weighted mean. The [composer](../tools/compose_task_fair_eligible.py)
imports the frozen [nice table and byte helpers](task-fair-vruntime.md).

## Scope and reference

The local Linux 7.0.0-56 header `include/linux/sched.h` defines
`sched_entity` with a load, virtual runtime, deadline, slice and
signed virtual lag. Its SHA-256 is
`66dc9210c0468cb4f601bd651bdd18347af0c93d095960425bbf83e15f6c3a50`.
The Linux [EEVDF overview](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Documentation/scheduler/sched-eevdf.rst)
and [fair scheduler source](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/fair.c)
are reference links for the project's pinned revision. Only the local
headers were available for inspection. The implementation and oracle
use the explicit exact-rational policy below. There is no live Linux
comparison or claim of identical Linux decisions. This model omits
groups, delayed dequeue, minimum-run protection and CPU migration.

## API

`native_fair_choose_v1(readbuf table, u64 cursor, mutbuf output)`
accepts 1 to 64 rows. Rows consist of the existing 40-byte accounting
record followed by a little-endian u64 for the remaining request in
nanoseconds. The caller supplies stable, disjoint buffers. Runnable
rows need 1 to 100,000,000 ns remaining. Blocked rows may have zero
remaining. Invalid flags, nice values and fractions disqualify the
whole input. The zero-based cursor must identify an existing row.

A valid decision returns 1 and writes exactly eight little-endian
u64 values. With no runnable rows it writes eight zeros. On invalid
input or an unrepresentable active request the function returns 0 and
preserves the output bytes.

| Word | Value |
| --- | --- |
| 0 | One-based chosen row |
| 1 | Eligible bitmap, with bit zero for the first row |
| 2 | Total runnable weight W |
| 3, 4 | Whole weighted mean and numerator over W |
| 5, 6, 7 | Whole winning deadline, numerator and denominator |

## Decision rule and bounds

For weight `w`, whole virtual time `v` and carry `r`, the exact score
is `V = v + r/w`. The weighted mean is `A = sum(w*V)/W`. A runnable
row qualifies if `V <= A`, including exact equality. Among eligible
rows the minimum of `D = V + 1024*remaining/w` wins. Equal deadlines
keep the first row encountered in circular order from the cursor. The
caller charges consumed time and subtracts that time from the remaining
request. This preserves the exact deadline until renewal.

The HIA computation subtracts the minimum runnable whole part before
weighting. Runnable whole parts must differ by less than 2^40 ns.
With at most 64 weights of at most 88,761, the offset sum is below
`64 * 88761 * 2^40 < 2^63`. A fraction comparison multiplies values
bounded by 5,680,704 and 88,761. Deadline comparisons multiply values
below 88,761. Every active request must fit the actual time counter
and the deadline whole part. A large absolute virtual origin by itself
does not cause rejection.

## Tests

The [test](../tests/test_task_fair_eligible.py) independently uses
Python fractions with the original absolute scores. Each of two runs
checked 9,806 selections, 104 idle decisions and 189 refusals. Across
all queue lengths, equal-score runs exercise every possible cursor.
The tests cover both sides of the mean, unequal denominators, exact
ties, the maximum mask, the spread boundary, overflow and unchanged
buffers on refusal. The accounting object was called 5,016 times.
All 40 nice levels preserve a partially consumed deadline. In three
one-nanosecond service simulations each task consumed exactly its
integer weight in nanoseconds and reached virtual time 1,024.

~~~sh
python3 -IB tests/test_task_fair_eligible.py --compiler "$DISJOINT" \
    --check-report validation/task-fair-eligible-20261226/summary.json
~~~
