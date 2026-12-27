# Consecutive relative sleeps on the two-thread disk image

The optional sleep-series build reuses a claimed HPET for up to 32
positive relative waits by one thread. The peer runs between each park
and wake. A new request requires matching task generations, an intact
previous interval and the recorded interrupt that first reached its
deadline. The next deadline starts at a fresh counter sample. Each
duration rounds up to the next 10 ns. The continuation also checks the
stored nanosecond interval independently of the rounded deadline.

The profile accepts the relative clock IDs and timespec ranges in
[disk-init-clock-sleep.md](disk-init-clock-sleep.md). Switching from
clock_nanosleep to nanosleep clears the old clock ID and pointer. The
host test alternates the two syscall forms and changes the duration
and request address. The disk programs advance the request pointer
after every wake. They test both syscall forms in separate runs.
The one-page user window and the entry and exit instructions remain
fixed. There is no general queue of simultaneous sleepers.

## Bounded history

Each completed wait consumes a four-word record with the initial HPET
sample, the last sample before the deadline, the first eligible sample
and the interrupt number. The 33rd positive wait stops this diagnostic
guest with code 22. It cannot overwrite the first record. This limit
is specific to this test kernel. A normal Linux process can continue
sleeping beyond the bound.

## Verification

```sh
python3 -ISB tests/test_disk_init_nanosleep.py --sleep-series \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For replay replace the last line with
`--replay --output validation/disk-init-sleep-series-20261227`.
The 16 additional PC and Q35 runs cover two, three, eight and 32 waits
and the capacity boundary. The 72 earlier guest cases run on the new
image. The host model adds 560 successful requests and 3,169 refusal
checks. The 26 direct Linux comparisons cover individual calls.
The sequence tests separately inspect counter crossings, saved frames,
generation changes, exit status and the complete scheduler workspace.
