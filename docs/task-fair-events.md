# Group-local sleep and wake with CPU redistribution

This [HIA adapter](../src/task_fair_events_v1.inc.hepta) connects the
existing [weighted lag operations](task-fair-lag.md) to
[two-level snapshots](task-fair-groups.md). The [composer](../tools/compose_task_fair_events.py)
reuses the validated group and [relocation arithmetic](task-fair-move.md).
The [host replay](../tests/test_task_fair_events.py) also links the
[CPU placement and dispatch](task-fair-cpu.md) and accounting functions.
Each numerical operation runs in a compiled HIA object. Python passes
buffers between calls, sequences events and checks independent rational
reference calculations. The model uses ordinary arrays on a serial
host thread.

## Interface and ordering

`native_fair_child_v1(snapshot, group, output)` takes a zero-based
group index. It writes one 48-byte flat queue row per global task slot.
The runnable bit is zero outside the requested group. All other
fields retain their original values, preserving slot indices between
sleep and wake, even if other tasks migrate. A disabled group's local
members can still sleep or wake. They have no active CPU assignments
until their group is enabled.

`native_fair_event_v1(snapshot, change, output)` returns a full
snapshot of exactly the input size. The 112-byte change contains a
zero-based task slot and group, then the expected old and proposed new
48-byte flat task records. All fields are little-endian. A successful
operation returns 1. A refusal returns 0 and writes nothing. Use stable
separate arrays and serialize each projection, calculation and update.

1. For sleep, project the task's group and pass that queue to
   `native_fair_sleep_v1`. Save the 88-byte result with the group
   index. Commit the first 48 result bytes as the new blocked row.
2. For wake, project that saved group again and call
   `native_fair_wake_v1` with the saved bytes. Commit the returned
   runnable row with the old blocked row as the expected value.
3. Rebalance all tasks after a change and before dispatch. Inactive
   tasks lose their CPU owners and wake placement can use a different
   CPU. Task coordinates remain group-wide, independent of CPU.
4. Collect all CPU decisions from the same snapshot. Apply 1 ns task
   and parent service charges in CPU order before taking the next
   snapshot.

The commit checks the current group and entire old row, a change in
runnable state, and unchanged nice, CPU and remaining request. Only
wake can change the virtual score. The first task returning to an
empty group keeps its old score. An enabled group rejoining a busy
root starts at the surviving weighted mean rounded down in units of
its own weight. The implementation checks score residues, affected
spreads, record sizes and representable completion times before
copying any output.

The caller must use the actual lag calculation for the proposed wake
score. The commit performs structural and arithmetic checks. It cannot
reconstruct the lag history from a pair of rows, detect changed peer
scores between projection and commit, or distinguish identical records
after slot reuse. The replay keeps stable task identities and uses
serialized changes. There is no claim of concurrent synchronization,
system-level context switches or Linux scheduler compatibility.

## Bounded waiting after redistribution

The baseline uses one global score for a group even if several CPUs
charge it at once. A local task can be overlooked because peers on
other CPUs keep its parent ahead of competing groups. The test keeps
a four-phase reproducer. Tasks 0 and 4 sleep successively, and task 4
wakes. All active tasks have CPU owners, yet task 4 receives zero
grants during the 32 rounds after wake. Balanced demand alone did not
bound its service delay.

The [waiting functions](../src/task_fair_wait_v1.inc.hepta) add a
bounded waiting policy at the point of dispatch. The age array holds
a threshold K from 1 to 1024 followed by one unsigned 64-bit age per
global task slot. For N tasks an age must remain below K + N.
Initialize all ages to zero. One round is one complete opportunity
for every active task's CPU to grant service.

* `native_fair_wait_pick_v1(ages, assigned, baseline)` takes the assigned
  mask and the original one-based choice from one CPU's decision.
  When at least one assigned task has waited K rounds, choose the
  longest-waiting such task, breaking ties by smallest global slot.
  Otherwise keep the original choice. The return value is one-based,
  65 for an idle CPU and 0 on refusal. The chosen task's own group
  receives the matching charge, even if the original choice was in
  another group.
* `native_fair_wait_step_v1(ages, active, served, output)` advances the
  ages once per round from the union of active masks and the set of
  actual grants. The masks must fit the array and service must be a
  subset of activity. Increment active but unserved entries and reset
  all others. The function checks representability of all increments
  before writing a new same-size array and returns 1 for success or 0
  for refusal.

For a continuously active task with one valid owner per round, after
reaching K it can lose only to another task of equal or greater age.
Each such winner resets to zero and cannot catch up before the waiting
task runs. There are at most N − 1 distinct competing winners. The
resulting maximum consecutive wait is K + N − 1 rounds, even through
ownership changes, provided ages follow each stable task slot, the
number of slots and threshold remain fixed and all CPUs dispatch on
every round. The test also uses a permanently favored first slot
with every queue size from 1 to 64.

This is an explicit tradeoff. The waiting rule can override weighted
eligibility and shorten waits for low-weight tasks at the expense of
proportional shares. No guarantee of real-time latency follows from a
bound counted in model rounds.

## Measured replay

The protected replay runs 22 phases of 32 rounds with 12 unit-demand
tasks, four groups, four equal-capacity CPUs and K = 8. It includes
sleeping the sole member of a group, wake into a populated group,
cross-group moves, moving into and out of disabled groups, sleep
while disabled, total idle and reactivation. The owner lists, loads,
accounting, rational placement costs and snapshot digests are in
the deterministic report.

| Observation | Result |
| --- | --- |
| Task 4 during its first 32 rounds back | 0 baseline grants, 3 with bounded waiting |
| Task 0 before sleep and after wake | CPU 1 then CPU 2 |
| Longest observed continuous wait with the policy | 8 rounds |
| Nonidle protected dispatches | 2,539 original choices and 85 overrides |
| Largest final load difference after each balancing pass sequence | 1 demand unit |
| All groups disabled | Four idle CPUs and no charged service |
| Final owner loads after all groups return | 3, 3, 3, 3 |

Both native runs agreed. Per run, including controls and boundary
tests, there were 398 successful projections and 398 committed
transitions. Checks refused 11 projections, 36 transitions, 13 wait
choices and 12 age updates. The dynamic and baseline runs together
made 3,136 dispatches, 192 idle decisions and 6,272 task and group
charges. Tests cover all task counts, group changes between sleep and
wake, stale rows, wrong sizes, excessive spreads, arithmetic limits,
malformed masks and bounded counter exhaustion. No protected phase
missed an active task. Every phase checked charge conservation at
both levels and disjoint service among CPUs.

~~~sh
python3 -IB tests/test_task_fair_events.py --compiler "$DISJOINT" \
    --check-report validation/task-fair-events-20261226/summary.json
~~~
