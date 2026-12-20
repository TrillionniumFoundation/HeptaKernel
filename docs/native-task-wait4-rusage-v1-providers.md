# Historical wait4/rusage providers alongside the new wait family

The current terminal/wait owner adds `native_task_wait_observe` and contains five
exports. The historical wait4/rusage caller was qualified with a different,
four-export owner. Its ABI contract binds the complete owner source, ABI, object,
metadata, and exports. Updating those historical hashes would change the
qualified graph.

The wait4/rusage build now explicitly uses the historical v1 provider graph.
`tests/fixtures/task_wait4_rusage_v1/` contains the exact owner and planner source
and ABI bytes from commit `b6e37630e75151909c513c6301947c481b4292fe`. The source
names in the frozen ABI documents continue to identify their historical origins.
`compatibility/task-wait4-rusage-v1-providers.json` separately records the actual
fixture paths and their complete identities.

`task_terminal_wait_v1_build_support.py` and `task_wait4_plan_v1_build_support.py`
are scoped versions of the complete original provider checks. Their only changes
select the named source/ABI fixtures, their explicit documentation, the v1 owner
module, and the historical origin field in each ABI. The provider gate reverses
those exact enumerated edits and recovers the hash-pinned original support files.
All original compiler, whole-object, relocation, export, metadata, and stack
checks remain in place. The current wait-family implementation continues using
the current owner and planner modules.

The original `task-wait4-rusage-step-abi.json`, caller source, author, independent
oracle, 1,958-case campaign, and runtime scope remain unchanged. The graph remains
four complete objects, 14 ABI records, 9 exports, five external relocations, and
4,608 metadata bytes. Its test campaign consists of 1,926 production entries and
32 controlled entries. A fresh run records the selected fixture paths and all
current source inputs; historical results are not relabeled as fresh results or
transferred to the five-export owner.

Run the source gate and fixture checks before building:

```sh
python3 -I -S -B tests/task_wait4_rusage_v1_providers.py
python3 -I -S -B tests/test_task_wait4_rusage_v1_providers.py
make check-task-wait4-rusage-step-source
make build-task-wait4-rusage-step-native
make test-task-wait4-rusage-step
make verify-task-wait4-rusage-step-saved
```

The Make variables accept explicit paths to the previously qualified core and
disjoint compilers. The provider gate executes no native entry. Even a successful
1,958-entry host run qualifies only this ordinary owned-buffer composition. It
executes no real `wait4` syscall or guest and does not qualify task authority,
blocking/waking, concurrent ownership, user copyout, or fault rollback. Full
Linux acceptance remains **HOLD**.
