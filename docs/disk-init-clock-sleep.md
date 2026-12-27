# Relative clock_nanosleep in the two-thread disk guest

The optional x86-64 profile accepts one relative clock_nanosleep
(syscall 230) or nanosleep (35) from the first runnable thread after
the initial two-thread schedule. The typed adapter decodes the low
32 bits of the clock ID and flags. For 230 the request address comes
from RDX and the remainder pointer stays in R10. The HIA scheduler
checks the syscall number against the saved registers before parking
the caller and checks the clock ID and request address on resumption.

With flags zero, CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME
and CLOCK_TAI use the same HPET elapsed-time counter. This guest
has no suspend or wall clock adjustment. It rounds the interval up to
10 ns and checks the counter at PIT interrupts while the peer runs.
Zero leaves the counter unclaimed. The first eligible sample at or past
the deadline wakes the caller. The previous sample must be earlier.
Interrupt delivery can make the actual wait much longer.

## Scope and results

The complete 16-byte timespec must lie in the user page starting at
0x600000. A missing byte produces EFAULT. Invalid seconds or nanoseconds
produce EINVAL. IDs 3 through 6 return EOPNOTSUPP. Reserved IDs 12
through 31 return EINVAL in this implementation. These errors follow
the raw Linux x86-64 syscall on the test machine. The suite exercises
12 and 15 from the reserved range.

A valid interval over 60,000,000 ns, TIMER_ABSTIME on an otherwise
supported clock, and remaining unimplemented clocks return ENOSYS.
The profile has no signal interruption, remainder writeback on EINTR,
concurrent sleepers, dynamic clocks or general address translation.
It leaves the default image unchanged.

## Reproduction

```sh
python3 -ISB tests/test_disk_init_nanosleep.py --relative-clocks \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For replay replace the last line with
`--replay --output validation/disk-init-clock-sleep-20261227`.
Omit `--relative-clocks` and use `validation/disk-init-nanosleep-20261227`
to replay the parent kernel. The Linux comparison covers return values,
untouched remainder words and the lower bound on elapsed time for 26
requests. It excludes guest-specific window faults and unsupported
intervals or modes. The host model checks 74 positive or zero-length
requests and 614 mutations of saved state. The guest suite checks 72
PC and Q35 boots, including poll and absent-device controls.
