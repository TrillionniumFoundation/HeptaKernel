# Relocating tasks and changing the runnable groups

The [two-level selector](task-fair-groups.md) compares different sets
of tasks in different virtual coordinates. These two [numeric HIA
operations](../src/task_fair_move_v1.inc.hepta) move a task between
sets or change one group's participation. The [composer](../tools/compose_task_fair_move.py)
uses the exact record validation, masks and weighted sums of the
selector. All slots are zero based.

* `native_fair_move_v1(input, task, destination_group, output)` moves
  a runnable task to another group, whether the groups are enabled
  or disabled. A disabled group's runnable members can still be
  relocated. Its members cannot be selected while it is disabled.
* `native_fair_set_group_v1(input, group, enabled, output)` changes
  one group's enabled flag to 0 or 1. A group may have no members.
  It joins the root competition only when enabled and occupied.

The input is the complete group snapshot. Pass a separate output
array of exactly the same size. Success returns 1 and writes a new
snapshot. A refusal returns 0 without changing either array. Wrong
sizes, invalid records, indices or flags, redundant moves and state
changes, blocked actors, overflow and excessive spreads are refused.
Both operations check the active root and addressed child queues.
Unrelated groups' local spreads are checked on their own descent.
All changes preserve CPU counters, flags on tasks, weights, remaining
requests, cursor positions and all uninvolved records. The caller
serializes snapshot changes.

## Coordinates and rounding

For a task with current score V and weight w, let A be the source
group's weighted mean including that task and B the destination
group's mean before insertion. For a nonempty destination preserve
the signed displacement from the source's quantized mean.

~~~text
w V' = w V − floor(w A) + floor(w B)
~~~

The exact displacement error `w (V' − B) − w (V − A)` has magnitude
strictly below one. The task keeps its remaining request, so its
deadline moves by the same amount as its virtual score. This
preserves a coordinate relative to the pre-insertion mean. If the
destination weight before arrival is W, the displacement relative
to the new mean shrinks by W / (W + w). The [sleep and wake
model](task-fair-lag.md) uses a different rule for retaining bounded
lag across sleep. An empty destination has no local reference, so
the task retains its old score.

The implementation splits each mean into a whole part and a residue
rounded down to the incoming weight's units. Only the residue needs
scaling. The product is below 5,680,704 times 88,761. A whole-part
spread below 2^40 bounds the signed difference between the old
score and the source mean. Adding 2^40 to that difference allows a
one-unit carry or borrow without using signed division. After
removing the bias the code checks addition or subtraction against
the destination, then validates the resulting request completion
and the local spread. No multiplication by a large absolute origin
is needed.

A newly participating group joins at the weighted mean of the other
active groups, rounded down in units of its own weight. When a move
also empties the source, that source has already left the mean.
When there are no surviving groups, the arriving group keeps its
previous score. This policy prevents an old inactive score from
providing an arbitrary head start against continuously active peers.
It does not preserve group lag through inactivity.

## Membership changes and fairness measurements

The [host test](../tests/test_task_fair_move.py) uses absolute
arbitrary-precision fractions to compute the placements directly.
It checks the signed displacement error and post-insertion dilution,
then verifies the entire snapshot byte for byte. Rejected operations
must leave the result unchanged. Tests include disabled and empty
groups, all 40 nice values, table sizes 1 through 64, two origins
almost 2^64 apart, fractional carries of both signs, unrepresentable
positions and completion times, and simultaneous source removal and
destination entry.

Each successful change runs the native group selector. The service
experiment carries the same seven tasks and three groups through
eight phases of 521 grants each. Each grant uses the HIA selector and
both HIA charges. No counters are reset on migration or at a phase
boundary. In each phase the test measures prefix discrepancy against
the product shares for that phase. With arbitrary starting scores,
entity i's lead over ideal service within a fixed queue is bounded by

~~~text
U_i = max(0, 1 + w_i (A_start − V_i,start) / 1024).
~~~

Eligibility gives this bound at each grant as in the [fixed-population
argument](task-fair-groups.md). For a singleton use zero. The deficit
bound is the sum of the other entities' lead bounds. The test combines
each local bound with the local fraction times the group bound and
checks every service prefix. All continuously runnable participants
received service in each measured phase. Waits count unserved grants
within each phase, including its initial and final intervals.

| Starting change | CPU ns by slot, 0 through 6 | Peak deficit in ns | Peak excess in ns | Longest wait in ns |
| --- | --- | ---: | ---: | ---: |
| Initial placement | 88, 69, 57, 94, 74, 55, 84 | 291/304 | 2607/3136 | 12 |
| Move task 2 to group 1 | 120, 94, 45, 69, 53, 55, 85 | 509/392 | 625/532 | 16 |
| Disable group 1 | 177, 138, 0, 0, 0, 82, 124 | 651/722 | 339/361 | 7 |
| Move task 3 to group 2 | 177, 139, 0, 77, 0, 50, 78 | 149/122 | 1354/1159 | 12 |
| Enable group 1 | 120, 94, 76, 53, 91, 34, 53 | 1051/1148 | 3499/3416 | 18 |
| Move task 1 to group 2 | 214, 32, 76, 40, 92, 27, 40 | 2173/2212 | 13/11 | 26 |
| Move task 0 to group 1 | 117, 54, 76, 69, 91, 45, 69 | 917/869 | 1164/869 | 15 |
| Move task 4 to group 0 | 101, 32, 66, 41, 214, 26, 41 | 189/152 | 5539/4424 | 26 |

Two local test runs matched. Each produced 666 migrations, 771
group state changes, 212 refused migrations, 20 refused group changes,
5,580 task selections, 27 idle selections and 8,336 charge calls.
Of the migrations, 108 tasks were ahead of the source mean, 87 behind,
195 equal and 276 had empty destinations. The model checks a bounded
two-level policy in ordinary arrays. It gives no global guarantee
under arbitrary repeated migration or group switching, and does not
implement Linux cgroup operation, synchronization or scheduling in a
running kernel.

~~~sh
python3 -IB tests/test_task_fair_move.py --compiler "$DISJOINT" \
    --check-report validation/task-fair-move-20261226/summary.json
~~~
