# Voluntary switches and group exit in disk-loaded init

The [timed pair](disk-init-timed-pair.md) gains a syscall scheduling path
after its timed wait and 16 preemptive owner changes. Both jobs belong
to PID 1 and share its file descriptions and page table. Each has a
separate user stack, saved integer frame and generation-tagged ready word.
The [test program](../tests/fixtures/disk_init_yield_jobs.S) is loaded
from read-only ext2 on PC and Q35.

## Reusing the process path

The original disk boot assembly, syscall capture code, frame bridge and
process cleanup provider still run. An [ABI adapter](../tests/fixtures/disk_init_yield_abi.S)
retains the frame pointer and incoming syscall number across the original
bridge call, then passes both and the internal status to the
[HIA scheduler](../src/disk_init_yield_v1.inc.hepta). The adapter assumes
the fixed trusted kernel frame supplied by the existing entry path.
It makes no decisions about tasks, registers to restore or exit semantics.

The kernel-tlb object for timer dispatch exports a second HIA function.
It recognizes two calls for this fixture only. The timer must already
have completed its 16 switches. The function checks the frame, user stack,
instruction boundary, tag, marker and both current-generation task words.
Other calls keep the original bridge result.

* For sched_yield (24), the bridge has already validated and processed the
  incoming frame, returning ENOSYS in RAX on this baseline. HIA parks the
  current ticket, claims its peer, records zero as the yielding task's
  eventual result and exchanges the full 20-word integer frame. The
  original user-return gate resumes the other job. The first switch
  restores B's interrupted timer frame, and the second restores A at the
  instruction immediately after its syscall.
* For exit_group (231), the existing process provider first closes the file
  descriptors and commits its terminal record. HIA checks the process
  state, terminating number and successful cleanup. It retires the active
  ticket and claims the remaining runnable job solely to retire its ticket.
  It checks duplicate retirement and subsequent dispatch fail. Control
  returns to the normal exit publisher and kernel halt. No user return
  follows group exit.

Each job calls getpid and verifies the common PID before the voluntary
handoff or termination. A wrong R15 tag at the yield site must produce a
diagnostic stop with status 22. In this case the process record stays
active, the original ENOSYS remains in the captured syscall frame, and
the complete timer workspace remains as it was before the attempted yield.

## Verification

| Per-board program | PIT interrupts | Voluntary switches | Terminal result |
| --- | ---: | ---: | --- |
| A yields to B, B yields back | 35 | 2 | A calls exit_group(42) |
| A yields to B | 35 | 1 | B calls exit_group(42) |
| Wrong tag on yield | 35 | 0 | Diagnosed stop, active process |
| Original timed pair | 35 | 0 | Original exit(42) |
| Original admission refusal | 4 | 0 | Unused workspace and exit(42) |

The [checker](../tests/test_disk_init_yield_jobs.py) rebuilds the parent
image before linking the candidate. It binds the QMP wire records,
numbered IRQ traces, runtime state, raw IRQ and syscall frames, process
record, task tickets and full workspace. It validates a normal and an
early group exit with distinct terminal generations for B. The original
exit syscall cases retain their original behavior. The two saved frames,
stack pages and other process resources are kept for inspection.

Ten cold boots gave 288 PIT interrupts, 128 preemptive changes, six
voluntary switches, four successful group exits, eight terminal tickets
and two diagnosed yield refusals. Both replays passed with 190 rejected
changes to observations. The emitted direct call bound was 12,760
bytes for the timer path and 7,208 for the new yield path including
the original captured frame and callback prologue. The existing bridge
returns before the new callback, so its own depth is separate.

Use the compiler, wrapper and archive described by the timed pair.
Run from the repository root.

```sh
python3 -IB tests/test_disk_init_yield_jobs.py --compiler "$COMPILER" \
  --output validation/disk-init-yield-jobs-20261226 --replay
python3 -IB tests/test_disk_init_yield_jobs.py --compiler "$COMPILER" \
  --qemu "$QEMU" --output build/disk-yield
python3 -IB tests/test_disk_init_yield_jobs.py --compiler "$COMPILER" \
  --output build/disk-yield --replay --pack build/disk-yield-pack
```

The two-job policy runs at most two voluntary switches after the
prescribed PIT sequence. The entry markers describe this fixed test
program. They confer no authority. This profile does not expose clone,
general per-thread identities, independent process lifetimes, arbitrary
yield requests or a complete Linux scheduling class. It leaves the
default boot selection unchanged.
