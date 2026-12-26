# A fourth HIA provider for process operations

The [composer](../tools/build_disk_init_process_ops.py) partitions
[the process memory profile](disk-init-process-vm.md) into two
ordinary providers behind the existing frame. A standalone build
uses objects 075, 102, 103 and 104. Objects 075 and 102 retain their
previous bytes. The two smaller providers separate metadata work
from scheduler, futex, identity, ownership and process operations.
Every one of the 118 existing helpers outside the two routing
routines is retained unchanged. Three helpers are private to both
objects. The old profiles still build their original triples.

| Caller | Provider | Calls |
| --- | --- | --- |
| Metadata | Process | process_route twice and process_dispatch once |
| Process | File | file_fd and hardlink_lookup once each |

The [HIA extension](../src/disk_init_process_ops.inc.hepta) adds
PR_SET_PDEATHSIG and PR_GET_PDEATHSIG (1 and 2) and
PR_SET_CHILD_SUBREAPER and PR_GET_CHILD_SUBREAPER (36 and 37).
Task bytes 122408 through 122423 hold the signal number and boolean
reaper flag. The first accepts zero or a signal through 64. The
second normalizes a full-width nonzero value to one. Reads store a
32-bit integer. The childless single task has no parent death or
child adoption events. These controls change its configured state.
The reference paths are the pinned
[prctl implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
and [signal limits](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/signal.h).
Default images and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_process_ops.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/process_ops
~~~

The [campaign](../tests/test_disk_init_process_ops.py) reconstructs
each ordinary object's ABI section, resolves all external calls
and compares the resulting instructions with the linked text. It
tests modified metadata, symbols, relocations and code, checks both
selectors and compares family controls on an isolated Linux child.
PC and Q35 verify 21 results and the complete page, then replay both
observations. The cumulative regression profile is `process_ops`.
