# Relative sleep with seconds and fractional seconds

The optional `--sleep-seconds` build accepts a nonnegative
`tv_sec` and `tv_nsec` from 0 through 999,999,999. The disk program
can request a second or longer through nanosleep or the four relative
forms of clock_nanosleep. A separate 60 ms ceiling still applies to
poll. The futex deadline format is unchanged.

The adapter bounds whole seconds before multiplication by one billion.
It checks the sum against 9,223,372,036,854,771,712 ns. The high bit
marks the request and the top 4,095 encoded words remain available for
negative system call errors. Invalid timespec fields return EINVAL,
including when the duration also exceeds the adapter limit. A valid but
unrepresentable duration returns ENOSYS in this image. Linux can accept
requests outside this representation.

The timer rounds nanoseconds up to 10 ns HPET units. It separately
derives a millisecond accounting value and a PIT estimate. The arm
operation checks the PIT addition for wrap and excludes reserved counter
values from the HPET deadline. Expiration depends on a measured HPET
crossing. The longest measured guest request is 1.000999999 seconds.
Long host cases advance a modeled HPET to one unit before and exactly
at the deadline.

## Reproduction

```sh
python3 -ISB tests/test_disk_init_nanosleep.py --sleep-seconds \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For replay use
`--replay --output validation/disk-init-sleep-seconds-20261227`
in place of the last line. The PC and Q35 campaign contains 116 boots,
6,418 PIT interrupts and 4,820 context switches. It checks 35 individual
Linux calls and 577 Linux calls in sequences. Replay rejects 20,184
modified observations. The earlier [rolling history](disk-init-sleep-ring.md)
build retains its binary identity and 60 ms limit. The single sleeper,
fixed syscall site and one user buffer page still apply here.
