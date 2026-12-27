# Four CPU handoff of suspended weighted kernel tasks

The [guest test](../tests/test_x86_smp_user_migrate.py) starts with
the complete [per-AP timed CPL3 profile](x86-smp-user-timed.md).
After the user tasks retire and their private pages are released,
the [weighted kernel workload](x86-smp-user-fair.md) runs 32 rounds
per CPU. The BSP captures all 607,728 bytes of the earlier profile
before releasing a second round of work on different CPUs.

## Handoff

1. All eight kernel tasks are suspended. Each CPU has returned to
   its own controller stack and published phase 2. The BSP waits
   for all four, emits the original records and releases the barrier.
2. The [fixture](../tests/fixtures/x86_smp_user_migrate.S) reads the
   hardware CPU number. Each controller is the unique receiver of
   one partner's two tasks. CPUs 0 and 1 exchange groups. CPUs 2
   and 3 exchange groups. The fixture grants a new affinity mask
   containing precisely the two peers.
3. [HIA](../src/task_fair_handoff_v1.inc.hepta) takes the source's
   376-byte prefix, target CPU and permit. It checks phase, pairing,
   both original owner and affinity fields, controller stack top,
   saved controller RSP and both saved task RSPs. A granted handoff
   produces a separate 96-byte CPU layout with the two new owners.
   The policy expects disjoint input and output buffers.
4. The fixture exchanges phase 2 for phase 3 exactly once, checks
   that a second call fails and installs the new layout. Everyone
   waits for phase 3 before dispatch. The existing HIA selector,
   wait limit and task and group accounting continue for 32 rounds
   per CPU. Phase 4 marks each receiving CPU's completion.

The receiving controller passes the original suspended stack pointer
to the native switch. There is no new stack setup. Each resumed task
records its own CPUID result, stack pointer, slot and cumulative
callee-saved service count. Its original stack sentinel must remain
intact. The receiving controller gets its own stack back at every
yield. The reference starts with the preceding profile's exact final
queues, task and group scores, waiting ages and counts. It recomputes
all choices and compares every byte in the second 32,768-byte snapshot.

## Results

Six four-CPU QEMU launches covered three PC and three Q35 boots. The
raw and packed replays each checked 640,496 bytes per boot and the
original interrupt logs. All four previous images also passed packed
replay after the [peak model correction](x86-smp-user-rejoin.md).

| Additional work | Per boot | Six boots |
| --- | ---: | ---: |
| Task pairs handed off | 4 | 24 |
| Existing tasks resumed on another CPU | 8 | 48 |
| Weighted choices | 128 | 768 |
| Wait limit overrides | 32 | 192 |
| Native switches | 256 | 1,536 |
| Task and group charges | 256 | 1,536 |
| Rejected handoff calls | 20 | 120 |

Each receiver tests a short record, wrong destination, missing
grant, short result and stale phase. A five-bit refusal witness
and a complete untouched result buffer are required. Host tests
exercise the same native HIA object in 104 combinations including
altered stack and ownership data. Across the first capture of each
board, replay rejects all 8,192 single-word changes in the new
records. The handoff chain needs 3,760 bytes. The earlier controller
peak of 10,624 bytes still leaves 54,912 bytes, and the worker
accounting path still leaves 11,152 bytes on its private 16 KiB stack.

An initial PC capture exposed a missing case in the earlier host
reference. AP2 had never dispatched pool slot 3 before the two
returning kernel jobs. Its first dispatch increased the recorded
peak from zero to 64. The previous reference rejected that exact
update. The corrected reference reproduces the original observation
and still rejects altered peak values. The guest code did not change.

The migration covers suspended cooperative kernel jobs in the shared
kernel address space, with a fixed one-to-one pairing and a single
quiescent handoff. User workloads stay on their original APs. No
user address space moves between CPUs. The policy does not calculate
an automatic balancing grant. The final cooperative stacks remain
suspended. General ongoing migration, stack recycling for these
eight workers and integration with the default boot path remain open.

## Reproduction

Use the same pinned inputs as the [weighted profile](x86-smp-user-weighted.md).

~~~sh
export HIA_DISJOINT
function run_migrate() {
    python3 -IB tests/test_x86_smp_user_migrate.py \
        --compiler "$K" --qemu "$QEMU" --switch-object "$TASK/switch-task.o" \
        --clock-gate "$CLOCK/clock-entry.o" --gate "$DUAL/irq-switch.o" \
        --entry "$DUAL/user-frame.o" "$@"
}
run_migrate --output build/user-migrate
run_migrate --output build/user-migrate --replay --pack build/user-migrate-pack
run_migrate --output validation/x86-smp-user-migrate-20261226 --replay
~~~
