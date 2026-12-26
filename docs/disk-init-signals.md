# Single-task signal state in the disk-init guest

The `sigmask` profile adds rt_sigprocmask and rt_sigpending on top of
[flock](disk-init-flock.md). The `signal-wait` profile adds a subset of
kill, tkill, tgkill and rt_sigtimedwait. Three 64-bit words at offsets
119568, 119576 and 119584 of the usercopy root hold the blocked,
process-pending and thread-pending sets. All three start empty.

## Mask and pending sets

The mask size must be eight. SIG_BLOCK, SIG_UNBLOCK and SIG_SETMASK
ignore the SIGKILL and SIGSTOP bits. A null input pointer queries the
mask without checking the operation. Input is read before writing the
previous mask, including with aliased pointers. A failure to write the
previous mask leaves the new mask in force. Unblocking pending signals
returns EOPNOTSUPP and preserves the mask because this image cannot
deliver them asynchronously. rt_sigpending returns zero to eight bytes
from the union of both pending sets in little-endian order.

## Self-directed delivery

The sole task has PID and TID one. Signal zero probes its existence.
The guest can queue blocked SIGHUP, SIGINT, SIGUSR1, SIGUSR2, SIGPIPE,
SIGALRM and SIGTERM. Repeats coalesce within each set. Thread-directed
events take priority over process-directed events. The lowest numbered
requested signal wins within a set.

A ready event can be consumed with a valid timeout or no timeout. A
zero timeout with no event returns EAGAIN. Sleeping, process groups,
real-time queues, handlers, restart, sigreturn and asynchronous delivery
are outside this implementation. A successful wait returns the number
and optionally writes 128 bytes of x86-64 siginfo with guest PID one,
UID zero and SI_USER or SI_TKILL. A bad output address consumes the
event and returns EFAULT. The guest validates the entire output range.
Linux may modify a prefix when a copy crosses a mapping boundary.

## Validation

Use the extended build procedure in
[the disk-init guide](disk-init-integrated-compat.md) with
`--usercopy signal-wait` and a fresh output directory. With G set to
the resulting directory and EMU to the qualified QEMU wrapper, run

```sh
python3 -I -S -B tests/test_disk_init_sigmask.py \
  --build "$G" --qemu "$EMU" --output build/sigmask-tests
python3 -I -S -B tests/test_disk_init_signal_wait.py \
  --build "$G" --qemu "$EMU" --output build/signal-wait-tests
```

The Linux child blocks its own SIGUSR1 and SIGUSR2, verifies the mask,
then sends to its own PID and TID. It checks the sender before projecting
host PID and UID to guest identities. Native checks include all offsets
of the 4 KiB data page. PC and Q35 run the same program and replay each
captured session. The Linux reference for the ordering is
[kernel/signal.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/signal.c).
