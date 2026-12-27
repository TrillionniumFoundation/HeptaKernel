# Reusing one HPET for bounded poll waits

The optional rearm image runs the disk-init caller and a second user
context on one processor. A positive poll with an empty descriptor array
requests at most 60 ms. An opt-in test workload counts down its requests
and asks for a new wait after each return. The two task slots move to
their next generation on each completed handoff. At most 32 waits fit
in this image.

The first wait installs the HPET mapping. Subsequent waits keep its
epoch, check the previous delivery number, then sample again. One
millisecond spans 100,000 counts of the 100 MHz model. The PIT triggers
the observations. A waiter returns on the first observed crossing of
its new deadline. Interrupt coalescing and late delivery can increase
the elapsed time. The test makes no real-time guarantee.

Each completion writes the initial reading, previous reading, crossing
reading and interrupt number. Replay checks that the deadline lies in
the last interval, relates each generation to the preceding one, verifies
the live state and all unused history bytes, and reconstructs the IRQ
trace and both user frames. An exhausted sequence must preserve the
last receipt. Zero and rejected requests must leave the clock untouched.

## Tests

The host fixture maps a private anonymous page at the model's register
address and allocates separate storage for page table words. It starts
the count just below the 32-bit rollover, varies IRQ delivery and
exercises backwards samples, stale state, unsupported device widths
and busy devices. These checks run on the same HIA text bytes as the
guest with two extra entry points. Each host trial starts with clean
page tables. The parent image does not undo the initial mapping on every
device setup error.

Run with the input tools used by the disk-init private futex HPET test.

```sh
python3 -ISB tests/test_disk_init_poll_hpet.py \
  --compiler "$KERNEL" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

Use `--replay` with the same output directory for a fresh rebuild and
comparison. The PC and Q35 cases include the earlier private futex
requests as controls. The model covers empty polls with fixed caller
frames. General fd readiness, signal interruption, migration and shared
device ownership remain open. The default kernel is unchanged.
