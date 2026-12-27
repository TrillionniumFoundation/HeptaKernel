# HPET monotonic time through native x86-64 SYSCALL

The single-threaded image uses the [PIT test's user ABI](x86-pit2-syscall.md)
and replaces the timer and callback with HIA. Each PC and Q35 boot issues
29 ring 3 SYSCALL instructions for clock_gettime, clock_getres and error
controls. The assembly observer maps one supervisor-only, non-executable
MMIO page at 0xfed00000. It exercises a busy counter first, then places
the stopped counter at 0x5ffd00000. The HIA setup checks for a 64-bit
counter with a period of 10,000,000 femtoseconds, refuses a busy device,
starts the timer and records the first sample at kernel GS offset 32.

Each read samples high, low and high again. Unequal high words require
another attempt, with a three-attempt limit. Subtraction from the origin
uses the full 64 bits. Division by 100,000,000 yields whole seconds,
and the remaining ticks times ten give nanoseconds. The register layout
and rate match the [QEMU HPET model](https://git.zx2c4.com/qemu/tree/include/hw/timer/hpet.h).
The resolution exposed by this profile is 10 ns.

All six enabled boots must cross the low-word rollover. The longest
instruction timing setting must reach a nonzero second. The verifier
checks every byte of the user page, including a late unaligned timespec,
the preserved register marker, the native LSTAR entry, logged ticks,
ordering and the final independent counter sample. The host runs the
shared PIT reference for return codes and Linux time properties. The
guest additionally moves one destination by three bytes. Two separate
boots disable HPET and must return ENODEV during setup without writing
an origin. Each enabled boot also requires EBUSY with the device running.

```sh
python3 -ISB tests/test_x86_hpet_syscall_v1.py \
  --kernel "$KERNEL_COMPILER" --capture "$CAPTURE_COMPILER_DIR" \
  --user "$USER_FRAME_COMPILER_DIR" --qemu "$QEMU" --output "$NEW_DIR"
```

For replay use `validation/x86-hpet-syscall-20261226` as output and
add `--replay`. Build the compiler directories with the syscall capture
and user frame bootstrap tools at the pinned Hepta revision as described
in the PIT test. The linked capture, callback, setup and return modules
are rebuilt and bound to the observation report.

The test assumes an exclusively owned writable user page, a fixed device
mapping and one CPU. Firmware discovery, other periods, hotplug, suspend,
SMP time synchronization and the disk-init syscall path remain open.
The time origin here is device activation. The result does not establish
system-wide Linux clock compatibility.
