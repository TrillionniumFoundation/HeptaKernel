# Sleeping at different depths in a user call stack

The optional `--sleep-stack` build supports nanosleep and relative
clock_nanosleep with a user stack pointer anywhere on the mapped
thread page, from 0x40006000 through 0x40006fff. It requires IF and
bit 1 in RFLAGS, permits the six arithmetic flags to vary, and checks
R11 against the hardware flags before parking. It keeps the old
poll and futex requirements.

On the first park HIA records the pointer and flags in the timer
state. Wake and rearm check that copy against the saved frame.
Modifying both copies of the flags in the frame still disagrees
with the timer. These checks cover the saved registers. The user
remains responsible for the return addresses in its own stack.

## Verification

```sh
python3 -ISB tests/test_disk_init_nanosleep.py --sleep-stack \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For stored captures, replace the last line with
`--replay --output validation/disk-init-sleep-stack-20261227`.

The guest descends through 1, 2, 9, 16, 128, 255, 509 or 510 calls,
issues a syscall from the leaf and unwinds back to the exit path.
The deepest leaf places RSP at the page base. Four flag patterns
and both sleep calls run on PC and Q35. Replay checks the leaf
return frame, timer and exit state. Across these 16 runs and 124
prior cases the guest recorded 7,564 interrupts and 5,600 switches.
All 25,060 replay mutations were refused.

The hosted model separately exercises every byte offset of the
page and 28,736 invalid or changed contexts. Only the earlier 35
Linux comparisons and 577 calls in sequences use Linux as the
oracle. Signal delivery, arbitrary stack mappings, concurrent
sleepers and full Linux compatibility remain open.
