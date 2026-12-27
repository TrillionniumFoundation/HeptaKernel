# HPET deadlines for a two-thread futex wait

This optional disk-init profile uses a 100 MHz HPET to determine expiry.
The existing PIT IRQ still enters the HIA scheduler, acknowledges the event
and switches the current user frame. The PIT receipt is checked on each
delivery. Its count no longer determines the timeout result.

The scheduler reserves three zeroed pages after the task area. The first
holds the clock receipt. Two dedicated page tables publish only the HPET
page at 0xfed00000 through an unused supervisor PDPT slot. The leaf is
uncached and non-executable. The mapping is constructed bottom up during
the first timed wait. The counter is started only after its period, width
and stopped configuration have been checked. A mismatched clock or an
occupied top-level slot refuses the operation.

For a positive relative timeout in nanoseconds, the deadline in HPET
counts is the initial sample plus the ceiling of the duration divided by
ten. The timer validates non-wrapping addition, ordered samples, the
original duration, start and previous PIT counts, and the saved target.
Each sample reads the high, low and high registers with a bounded retry
on rollover. The first delivered IRQ that observes a count at or beyond
the target returns ETIMEDOUT. A peer may win by waking the sleeper
before that IRQ. The capture records the last two samples, so replay
checks the actual crossing independently of the nominal PIT rate.

## Scope

This uses a single virtual CPU, one pair of owned stacks, one private
futex key and a single timed transaction per boot, with a 60 ms limit.
The mapping and HPET remain owned until termination. Scheduling latency
can extend the wait. General mapping lifetime, clock sharing, rearming,
absolute deadlines, signals and arbitrary process address spaces are
outside this experiment. The default kernel profile is unchanged.

## Reproduction

Use the same kernel, bootcall, Hepta source and QEMU inputs as the
private futex timer test. Run from the repository root with a new
output directory.

```sh
python3 -ISB tests/test_disk_init_futex_hpet.py \
  --compiler "$KERNEL" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For the archived run, replace the final output directory with
`validation/disk-init-futex-hpet-20261226` and add `--replay`.
The test rebuilds the parent and candidate, verifies both ELF images
and stack bounds, compares scheduler and user frames with IRQ traces,
and checks both forms of the QMP journal. The archive uses canonical
paths for the local QEMU executable, kernel, stimulus disk and trace.
Only the launch command is relocated.

PC and Q35 each exercise two peer wakes, three expirations and a
request over the limit. The recorded 1 ns, 10,000,001 ns and 60 ms
requests expire after 1, 2 and 7 PIT deliveries respectively. These
are observations for the pinned configuration. Replay derives expiry
from HPET samples and checks the entire saved IRQ sequence.
