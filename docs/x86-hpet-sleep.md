# Interrupt-driven nanosleep in a native system call

The single-threaded PC and Q35 test has an HIA system call entry, sleep
callback, interrupt gate, acknowledgement, and both kernel and user
returns. The assembly observer sets up the initial machine state, IDT,
memory mapping and caller. It has no interrupt return or system call
return implementation. Execution enters via one real CPL3 SYSCALL site.

* Number 35 reads a relative timespec from RDI. Number 230 reads it from
  RDX with CLOCK_MONOTONIC in EDI. The low flag bit selects an absolute
  deadline. Remainders do not change on uninterrupted completion.
* The callback checks the complete request against the one owned user
  page. Three aligned reads per unaligned word handle a straddling value.
  Negative fields or nanoseconds outside the normalized range fail.
  The guest bounds whole seconds at 9,223,372,035 before conversion.
* The HPET runs at 100 MHz. Fractional ticks round up. The time origin
  is activation of the counter. With the PIC otherwise masked, IRQ0
  wakes the processor from HLT using channel 0 in periodic mode with a
  divisor of 11,932. Each wake checks the actual HPET deadline again.
  Late wakeups are possible. The nominal tick interval is not used to
  compute elapsed time.
* The gate uses the checked timer-frame profile with the saved CS
  comparison specialized for a caller interrupted inside SYSCALL.
  Active gate CS is 0x18, interrupted CS is 0x08, SS is 0x10 and IST
  is zero. The handler checks the per-CPU armed marker and frame depth,
  acknowledges the PIC, and resumes the same frame. The test compares
  the total IRQ count with the sum of the waits' observed wakeups.

The user page, saved marker, caller return values, hardware frequency,
clock rollover, both positive wait forms, elapsed deadlines, invalid
requests and error paths are checked in six boots. The Linux comparison
uses actual x86-64 syscalls. Three addresses relative to the guest-only
mapping are excluded from the Linux comparison. An absolute deadline
that is still in the future for the guest has elapsed on the host, so
each side is checked against its own clock origin.

Build the pinned kernel, syscall-capture and user-frame compilers as
described in [the monotonic clock test](x86-pit2-syscall.md). Use the
[interrupt wait compiler](x86-irq-wait.md) in a new directory. Then run

```sh
python3 -ISB tools/rebuild_hia_irq_sleep.py --root "$HEPTA" \
  --wait "$WAIT" --output "$GATE"
python3 -ISB tests/test_x86_hpet_sleep_v1.py --kernel "$KERNEL" \
  --capture "$CAPTURE" --user "$USER" --wait "$WAIT" --gate "$GATE" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For saved observations set the last output argument to
`validation/x86-hpet-sleep-20261226` and add `--replay`. Gate and
callback identities and the live Linux checks still run. The profile
assumes a live PIT and an exclusively owned, mapped HPET. It does not
schedule another thread while waiting. Signals, remaining-time copyout
on interruption, other clock IDs, arbitrary address spaces, suspend,
and integration with the disk-init scheduler remain open.
