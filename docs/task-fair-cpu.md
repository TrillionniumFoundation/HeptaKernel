# Capacity-aware placement and CPU-local dispatch

The [HIA functions](../src/task_fair_cpu_v1.inc.hepta) operate on a
[two-level queue](task-fair-groups.md) and a second array describing
available CPUs, task demand and affinity. The [composer](../tools/compose_task_fair_cpu.py)
imports the pinned queue arithmetic. A caller can use the same queue
snapshot to select one task per CPU, then serialize its service charges.
The tests use a real compiled HIA object with ordinary user-space byte
arrays on one host thread. The CPU slots are numerical model inputs.

## Layout

Each call takes two separate stable input arrays and one separate
48-byte result. The first array is a complete two-level snapshot.
All words of the second array are little-endian u64.

| Position | Meaning |
| --- | --- |
| Word 0 | CPU count C in 1 through 64 |
| Word 1 | Zero-based task slot for placement or zero-based CPU slot for dispatch |
| Next C words | CPU capacities, each from 1 through 1024 |
| Three words per global task slot | Demand from 1 through 1024, nonempty affinity mask, CPU owner |

Bit i of affinity permits CPU i. Bits beyond the declared array are
invalid. A CPU owner is 0 for unassigned or a **one-based** CPU number
allowed by the mask. This check also applies to inactive entries. A
task contributes demand only when runnable in an enabled group and
assigned. The caller supplies demand as a load estimate separate from
nice, which controls local service selection. The partial sum of demands
is at most 65,536. Capacity is a relative weight. Loads can exceed it.

Invalid input or output size returns 0 and preserves the destination.
A successful call returns 1. Each call validates record shapes and
indices. Dispatch additionally checks virtual spreads within the chosen
CPU's active root and selected subtree.

## Placement

`native_fair_place_v1(snapshot, layout, result)` returns six words.

1. Global mask of all active tasks, including unassigned ones.
2. Old CPU number.
3. Recommended CPU number.
4. Previous source load, or zero for an unassigned task.
5. Projected destination load.
6. Destination capacity.

For an inactive task, words 3 through 6 are zero. Apply word 3 to the
task's owner field before the next proposal. A sweep visits all tasks
in global slot order. Repeat until an entire sweep leaves the mapping
unchanged.

The objective is the sum over CPUs of squared load divided by capacity.
For a task of demand d and an allowed CPU of capacity C with other
tasks' load L, adding that task increases the objective by
`d (2 L + d) / C`. Compare `(2 L + d) / C` using cross products.
Every product is below 2^28. Equal minima retain an existing assignment
when possible and otherwise choose the lowest CPU number.

After assigning active tasks and clearing inactive owners, each further
move strictly decreases the objective. Finitely many legal mappings
imply convergence under fixed inputs. The result is a local optimum
against moving one task. Task swaps, search for a global optimum,
automatic demand estimation and live CPU removal are outside this model.

## Dispatch and accounting

`native_fair_cpu_v1(snapshot, layout, result)` returns six words giving
the assigned active task mask, local active group mask, eligible group
mask, chosen one-based group, eligible task mask and chosen one-based
task. Empty CPUs return six zeros. A single task has at most one owner,
so simultaneous choices from the same snapshot cannot select the same
task. Unassigned tasks need placement before dispatch.

The [replay driver](../tests/test_task_fair_cpu.py) collects one result
per CPU from a single snapshot. In CPU order it charges the selected
task and its group 1 ns each using the existing native HIA accounting
function and advances the cursors. A group chosen on several CPUs
receives several charges. The group and task scores are global. The
candidate masks and eligibility means are CPU-local. There is no
claim of global product shares, real concurrency, CPU hotplug, Linux
scheduler equivalence or kernel integration.

## Reproduction

A separate Python model computes the **entire** rational objective
for every allowed CPU and projects the two-level queue for each local
choice. The test checks input preservation, output bounds, pinning,
strict improvement, stable sweeps, masks up to bit 63, nonoverlap and
completeness of CPU choices, and task and group charge conservation.

| Workload | Final loads | Changes | Sweeps including stable pass |
| --- | --- | ---: | ---: |
| 16 equal tasks initially on CPU 1, four equal CPUs | 128, 128, 128, 128 | 12 migrations | 2 |
| 14 unit demands, capacities 1024, 512, 256 | 8, 4, 2 | 14 assignments | 2 |
| Seven tasks with restricted affinity, capacities 300, 600, 900 | 18, 12, 21 | 6 migrations | 3 |
| 64 independently pinned tasks | 1 on each CPU | 64 assignments | 2 |

Two native runs matched. Each exercised 134 assignments, 57 migrations,
51 detachments, 121 retained owners, 44 inactive unassigned cases,
1,423 local choices, 116 idle results, 55 refusals and 2,688 charges.

~~~sh
python3 -IB tests/test_task_fair_cpu.py --compiler "$DISJOINT" \
    --check-report validation/task-fair-cpu-20261226/summary.json
~~~
