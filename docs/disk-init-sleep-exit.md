# Exiting directly from a sleep continuation

The optional `--sleep-exit` image allows a thread resumed from a
relative sleep to issue exit_group inside the current call. There
is no need to restore R13 or R15 to scheduler markers or unwind
to a fixed user stack pointer.

The scheduler checks the completed HPET crossing, saved general
registers, elapsed wait and active generation. The exit must use
syscall 231, the expected user selectors, a stack pointer in the
thread's page, and a return address in the executable page. RCX
and R11 must agree with the saved instruction pointer and flags.
Retirement still requires the current owner ticket and the process
exit record. A yield or an exit without a prior timed sleep uses
the original checks.

## Reproduction

```sh
python3 -ISB tests/test_disk_init_nanosleep.py --sleep-exit \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For replay replace the last line with
`--replay --output validation/disk-init-sleep-exit-20261227`.

The host fixture maps the process exit record at 0x4145b0. It
tests 3,838 valid continuations and 81,422 invalid conditions,
including a live process, a mismatched syscall number and pending
cleanup. Rejection must leave the task, request and clock intact.

PC and Q35 each run eight leaf exits at depths 1 through 510, plus
86 prior runs. The guest checks the preserved integer registers
before exit. Replay verifies both frames, including the leaf stack
pointer and the distinct return site of exit_group. Across 188 runs
there were 9,300 interrupts, 6,464 switches and 36,472 rejected
observation mutations. The prior 35 single Linux comparisons and
577 sequence calls retain their earlier scope. Arbitrary process
creation, independent address spaces, signals and simultaneous
sleeping tasks remain open.
