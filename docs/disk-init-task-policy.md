# Task policy controls

The [task policy provider](../src/disk_init_task_policy.inc.hepta)
extends [memory sealing](disk-init-memory-seal.md) with eight
prctl operations. Every other command retains its existing route.

* PR_GET_DUMPABLE and PR_SET_DUMPABLE query and change the
  task's owner-dumpable flag. Task byte 122747 records the
  inverse, so a fresh task starts owner-dumpable.
* PR_GET_TIMING reports statistical timing. PR_SET_TIMING
  accepts that mode and rejects timestamp mode.
* PR_GET_TIMERSLACK and PR_SET_TIMERSLACK use the full 64-bit
  nanosecond value at task bytes 122424 through 122431. Zero
  resets to the guest default of 50,000 nanoseconds.
* PR_GET_THP_DISABLE and PR_SET_THP_DISABLE use task byte
  122748 for the enabled, disabled and except-advised states.

This single-task profile exposes preferences. It does not
generate core files, coalesce timers, allocate huge pages or
implement process inheritance. The default build and full Linux
acceptance remain unchanged. See Linux
[kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
and [include/uapi/linux/prctl.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/prctl.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_task_policy.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/task_policy
~~~

The [campaign](../tests/test_disk_init_task_policy.py) checks
10,112 frames and 1,352 Linux comparisons. The Linux child
changes only its own preferences and compares resets against its
inherited timer slack. PC and Q35 each verify 27 calls, full-page
output and saved replay.
