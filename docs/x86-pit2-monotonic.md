# PIT channel 2 as a short monotonic interval

The ring 0 HIA sampler reads the gate and latches the 16-bit count. It takes
a reload value and returns elapsed ticks inside a single mode 0 countdown.
An inactive gate or an expired interval yields `-EAGAIN`. The caller owns
the channel exclusively and must use the same reload value as the setup.
There is no epoch across reloads. At 1,193,182 Hz the 60,000-tick window
is about 50 ms.

The assembly observer is test infrastructure. It brackets each HIA read
with independent latches and calls the native HIA monotonic converter.
The host checks the order of all three reads, strict forward progress in
this workload, integer nanosecond conversion, and nominal resolution.
It alters each field and the success marker to exercise rejection.
There are 16 samples per boot on PC and Q35 at three TCG instruction
clock shifts (2, 3 and 4).

Run from the repository root with paths to the pinned tools.

```sh
python3 -ISB tests/test_x86_pit2_monotonic.py \
  --kernel "$KERNEL_COMPILER" --disjoint "$DISJOINT_COMPILER" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For offline verification set the output to
`validation/x86-pit2-monotonic-20261226` and append `--replay`.
Replay rebuilds the image and requires matching tool and capture hashes.
The test covers direct kernel calls. User entry, address validation, IRQ
accounting, prolonged timekeeping and Linux acceptance remain open here.
