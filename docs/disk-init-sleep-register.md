# Keeping user R12 across a timed sleep

The optional `--sleep-register` image keeps R12 independent of the
poll countdown for nanosleep and relative clock_nanosleep. A zero
timeout or an immediate error still returns directly. For a positive
sleep HIA stores R12 in word 145 of the clock page and validates it
against the parked frame on wake and rearm. Only the poll path uses
the register as a remaining count.

The host tests issue triples of alternating sleep calls with 73 input
patterns in each starting order. They check all 438 successful frame
round trips and 1,168 damaged or stale states. The guest uses values
including 1, 60, 61, bit 63, the all-ones word and mixed high and low
bits. Each guest compares R12 after unwinding its call stack. Replay
also checks the saved frame, timer word, terminal request and CPU.

## Reproduction

```sh
python3 -ISB tests/test_disk_init_nanosleep.py --sleep-register \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

To use the committed PC and Q35 runs, replace the last line with
`--replay --output validation/disk-init-sleep-register-20261227`.
The 156 launches include 16 new cases and 140 earlier regressions.
They recorded 8,142 interrupts and 5,888 switches. The 28,080
observation mutations were rejected. Only the prior 35 comparisons
and 577 calls in sequences use a live Linux reference.

This image still needs the scheduled pair's R13 and R15 markers
on sleep entry. It does not handle arbitrary task creation, concurrent
sleepers or asynchronous signals.
