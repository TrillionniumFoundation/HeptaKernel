# Relative nanosleep in a two-thread disk guest

The optional disk-init scheduler supports one x86-64 nanosleep (35)
on the first thread after the pair has completed its initial schedule.
The adapter reads the two little-endian words of the request from a
single 4096-byte user window at 0x600000. Unaligned requests and the
last complete 16-byte interval work. A pointer outside that range
returns EFAULT. Negative seconds or nanoseconds and nanoseconds at
or above one billion return EINVAL.

The supported range runs from zero through 60,000,000 ns. A valid
longer request returns ENOSYS in this profile. The adapter uses a
private tagged value to carry the request to the scheduler. It
leaves the user argument registers and remainder storage alone.
Zero completes without claiming the clock. A positive request parks
the caller, runs the peer and compares HPET samples at PIT interrupts.
The previous sample must be strictly below the deadline, and the
first eligible sample must reach it. The 10 ns counter rounds the
request up. The millisecond field only bounds the existing scheduler
bookkeeping. Completion can be much later than the requested time.
For example, the PC guest observed 9,363,700 ns for a 1 ns sleep.

These tests cover a single CPU and a fixed syscall entry, stack
and scheduling sequence. General userspace address translation,
signal interruption, remaining time on EINTR, multiple simultaneous
sleepers and absolute deadlines remain open. The default image is
unchanged.

## Reproduction

```sh
python3 -ISB tests/test_disk_init_nanosleep.py \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For stored observations use --replay and point --output to
validation/disk-init-nanosleep-20261227. The test rebuilds the image,
checks both compiler outputs, verifies the call graph and both stack
bounds, and reconstructs every stimulus. It compares 11 requests
against Linux x86-64. Two window-specific errors and two unsupported
durations are excluded from the Linux count. The host model uses a
private device page and replaces only the privileged page invalidation
with a recording store. It tests a sample immediately before the
deadline and another exactly at the deadline.

The archive contains 36 PC and Q35 boots, including six previous
poll or absent-device controls. Replay checks the complete saved user
frames, page table entries, interrupt sequence, HPET history and
process exit. The 6,156 altered observations must all fail.
