# Clocked expiry in the x86 HIA ready set

The single-BSP test links the same ready-set and deadline bodies as the
four-CPU timeout campaign. A separate HIA path programs the guest 8254
channel 2 in mode 0 with divisor 1193, drives its gate at port 0x61, and
polls OUT2, bit 5. The port assignments and terminal-count convention
follow the pinned Linux tree at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d,
arch/x86/kernel/tsc.c (PIT calibration) and include/linux/i8253.h.
The test has exclusive use of channel 2. It checks the speaker is quiet
and restores the gate byte even on poll exhaustion. It does not restore
an earlier counter program. A zero sample count is an error, including
an immediately high output. Each wait has a limit of 262144 reads.

The HIA caller arms a one-tick deadline before committing a block, checks
that no task is selectable and that early expiry returns EAGAIN, then
advances logical time by one only after seeing terminal count. The first
deadline crosses unsigned wrap. Each of 32 rounds stores its sample count
in a separate word. The same task is eligible for selection again after
expiry. Wrong CPU and short extent return ENODEV with an unchanged arena.

Run from the repository root with the qualified kernel compiler and QEMU
wrapper. For a fresh run use an absent output directory and omit --replay.

```sh
python3 -I -S -B tests/test_x86_pit_timeout.py \
  --compiler "$KERNEL_COMPILER" --qemu "$QEMU" \
  --output validation/x86-pit-timeout-20261226 --replay
```

The receipt binds three ELF images and the full 4120-byte observation
for every launch. PC and Q35 each run four repetitions per instruction
clock shift (2, 3, 4) and two invalid inputs. The expected 2717, 1359 and
679 low samples are specific to these images and single-threaded
instruction-counted TCG. They are regression values only. The test
checks every word, including padding, and mutates each word once per
board, case and shift. Interrupts remain masked. IRQ delivery, timer
preemption, clock calibration on hardware and general Linux timekeeping
remain open.
