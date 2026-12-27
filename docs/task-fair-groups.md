# Two-level proportional service

The [HIA selector](../src/task_fair_groups_v1.inc.hepta) takes one
snapshot of up to 64 groups and 64 tasks. It chooses an enabled group
with runnable members and then a runnable member of that group.
[The composer](../tools/compose_task_fair_groups.py) reuses the existing
nice weight table. Both levels follow the rational [weighted eligibility
and deadline rule](task-fair-eligible.md). Group nice is a model input
that selects the same 40 weights as a task. The model has no cgroup
controller, per-CPU load distribution, quotas, throttling or arbitrary
depth. There is no claim of Linux runtime or EEVDF equivalence.

## Snapshot and decision

Call `native_fair_groups_v1(snapshot, decision)` with separate, stable
input and output arrays. All fields are 64-bit little-endian words.
The first three words give group count G, task count T and a zero-based
group cursor. Both counts must be in 1 through 64. Next come G group
records and T task records, 56 bytes each. Every record has the
48-byte [flat queue layout](task-fair-eligible.md) followed by one
additional word.

| Field | Group | Task |
| --- | --- | --- |
| 0 | Enabled, 0 or 1 | Runnable, 0 or 1 |
| 1 | Signed nice | Signed nice |
| 2 | Accumulated service in ns | Accumulated service in ns |
| 3, 4 | Virtual whole part and residue | Virtual whole part and residue |
| 5 | Remaining request in ns | Remaining request in ns |
| 6 | Zero-based global task cursor | Zero-based group index |

Each cursor or index must be in range. Every request must be 1 through
100,000,000 ns, and completion must fit both whole-time counters, even
for inactive rows. The selector checks the strictly less than 2^40
whole-part spread of the active root and of the selected child queue
only. Tasks in separate groups can have entirely different virtual
origins. The two scans compute fractional means from the running
minimum, adjusting the prior numerator by the prior total weight times
any downward change in origin. At most 64 weights of 88,761 each keep
the centered numerator below 2^63. Eligibility uses cross multiplication,
and the first minimal eligible deadline from each cursor wins a tie.

On success the function returns 1 and writes exactly 48 bytes. Bad
shape, invalid arithmetic or a wrong output size returns 0 and leaves
the destination unchanged. The six output words give

1. A mask of groups with runnable members, including disabled groups.
2. The enabled subset of that mask.
3. The eligible subset of enabled, occupied groups.
4. The chosen group number, starting at 1.
5. The eligible task mask in global task slots for that group.
6. The chosen global task number, starting at 1.

An idle decision has zero for words 2 through 6. Disabling a group
leaves its tasks intact. Selection does not charge CPU time, change
cursors or relocate scores. The caller handles changes to the snapshot.

## Service bound for a fixed population

Assume fixed positive weights, continuously runnable tasks in enabled
groups, equal initial virtual scores within each queue, and 1 ns grants
charged exactly at both levels. Renew requests after each grant. For a
queue with total weight W, after k grants its mean has advanced by
1024 k / W. A selected entity i has received at most k w_i / W grants
at that point by eligibility. Its excess over its ideal share after the
next grant is strictly less than one. Unselected entities cannot increase
their excess. The discrepancies sum to zero, so no deficit exceeds
n − 1 for n entities, with zero discrepancy for a singleton.

A task's discrepancy against its product share equals its within-group
discrepancy plus its within-group fraction times its group's discrepancy.
Hence its absolute discrepancy is at most

```text
(number of runnable siblings) + (local fraction) * (number of competing groups).
```

Positive shares and a constant bound exclude indefinite starvation in
this mathematical model. The implementation is limited by representable
counters and queue spreads. This proof gives no comparable assurance
under arbitrary membership changes, intermittent execution or variable
grant sizes. Small shares can mean very long waits.

## Differential measurements

The [test](../tests/test_task_fair_groups.py) projects each level to
a flat queue and calculates both decisions using Python fractions on
absolute virtual scores. Every simulated grant runs native HIA selection
and two native charge calls. Prefix error uses integer cross products
against ideal product shares. Waits count consecutive unserved grants,
including initial and final intervals.

| Population | Grants | Service by task in ns | Largest deficit in ns | Largest excess in ns | Longest wait in ns |
| --- | ---: | --- | ---: | ---: | ---: |
| One task | 10 | 10 | 0 | 0 | 0 |
| Three active groups plus an empty nice −20 group | 4,096 | 944, 738, 659, 658, 1097 | 1991/2296 | 913/1148 | 7 |
| Nice −20 and 19 groups, second group also split −20 and 19 | 13,000 | 12997, 2, 1 | 4931/4932 | 27360577/27365202 | 11835 |
| 64 equal groups, one task each | 256 | 4 each | 63/64 | 63/64 | 63 |
| One group with 64 equal tasks | 256 | 4 each | 63/64 | 63/64 | 63 |

Every active task received service. Two independent test executions
agreed on 18,166 selections, 100 idle decisions, 39 refusals and
35,236 charges per run. The report contains the exact nested weights
as nice values and ideal fractions. Cases include every table size,
bit 63, changing masks, equal deadlines, maximum carry, large origins,
malformed rows, selected-subtree spread and completion overflow.

~~~sh
python3 -IB tests/test_task_fair_groups.py --compiler "$DISJOINT" \
    --check-report validation/task-fair-groups-20261226/summary.json
~~~
