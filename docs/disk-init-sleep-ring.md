# Consecutive sleeps with a rolling history

The optional `--sleep-ring` image reuses 32 HPET records for positive
relative [sleep requests](disk-init-sleep-series.md). A request that
follows the 32nd wake now resumes in user mode. Each completed wait
advances the generation, including when the storage index goes back to
zero. The park and wake tickets start from generation 10 and reserve
40 high bits. The scheduler refuses to arm after 2^40 − 11 completed
waits. The separate poll countdown retains its original limit.

The HIA rearm path checks the previous wake's four recorded words
against the live timer state before sampling another deadline. Only
the storage offset uses the low five bits of the record number. The
count, timer state and task tickets use the full number.

## What can be checked after wrap

The capture contains the last 32 counter crossings and the terminal
interrupt frame. Replay reads those rows in chronological order. It
checks the number of preceding interrupts against a range for the
overwritten prefix. It cannot reconstruct a missing previous sample.
After wrap the reported elapsed nanoseconds cover the retained rows
only. The guest checks each return before issuing the next call. The
host tests observe every step, alternate the two syscall forms, change
clock IDs, corrupt prior receipts and run up to 1,025 waits per trial.

## Reproduction

```sh
python3 -ISB tests/test_disk_init_nanosleep.py --sleep-ring \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For replay replace the last line with
`--replay --output validation/disk-init-sleep-ring-20261227`.
The 98 PC and Q35 boots include both old 33-call cases, plus 63, 64,
65, 129 and 256 calls. The series execute 1,448 waits, overwriting
838 rows. Linux comparisons include 26 individual calls and 577 calls
in sequences. The guest still uses one sleeping thread, one runnable
peer, one user buffer page and fixed entry sites on one CPU. Requests
above 60 ms, absolute waits and signal interruption remain outside
this profile.
