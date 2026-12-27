# Returning to multiple sleep sites

The `--sleep-sites` build admits sleep continuations inside the user
executable page. The first possible RIP follows a two-byte SYSCALL at
the ELF entry point. The last is the last byte of that mapped page.
The check binds the hardware return address in RCX to the saved RIP.
It checks the interval. It does not inspect the instruction stream.

Before parking, HIA saves the syscall number, address of the timespec
and continuation independently of the return frame. The wake and
rearm paths check these words, the clock selector, and the preserved
frame. A change to both copies of the return address in the saved
frame still disagrees with the timer. The separate poll and futex
paths retain their existing return sites.

The test program places consecutive calls 64 bytes apart and alternates
nanosleep with relative clock_nanosleep. Each request advances the user
pointer and increases the duration by half a millisecond. Both entry
orders run in ring 3 with 3, 6, 34 or 48 calls on PC and Q35. These
eight boots add 182 waits to the 116 earlier runs. Replay checks the
terminal registers, return site, pointer and last 32 timer crossings.
After a wrap the earlier crossings cannot be reconstructed.

## Reproduction

```sh
python3 -ISB tests/test_disk_init_nanosleep.py --sleep-sites \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For archived replay replace the last line with
`--replay --output validation/disk-init-sleep-sites-20261227`.
The hosted fixture exercises 3,838 return addresses with each syscall.
Only the guest tests execute user instructions. Their 124 runs recorded
6,984 interrupts and 5,312 switches. The 35 Linux comparisons and 577
Linux calls in sequences retain the earlier scope. The additional
multi-site guest cases use expected register values and HPET samples.

This optional image still uses a known stack top, flags and exit site.
One peer runs during the wait. Signals, multiple simultaneous sleepers,
and absolute timers remain open.
