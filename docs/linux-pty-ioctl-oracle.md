# Bounded native Linux x86-64 PTY ioctl reference

The source inventory and the runtime are separate: the repository lock selects
three Linux UAPI blobs for the ioctl definitions; a real Linux x86-64 LP64
host handles the resulting numeric requests through its own kernel. The JSON
identifies the exact source commit/tree/header blobs and the running kernel
release separately. The runner does not boot the pinned Linux source tree.

The tool checks for tracked x86 overrides, hashes each staged input back to its
Git blob identity, and compiles four independent numeric assertions. The
generic ioctl definitions use exact staged blobs, with a one-line forwarding
header for the unoverridden x86 asm include. The fixture uses the host C
library only for normal system-call and process support; it does not take the
four command numbers from host headers. A changed GET-direction macro must
fail its named compile-time assertion.

Each of 64 histories operates only on two PTYs allocated by the test itself.
The test observes distinct PTY numbers and lock state, locked-peer `EIO`,
independent lock state after unlocking only one master, a corresponding
unlocked slave descriptor with the expected device minor, access mode and
close-on-exec, and relocking without invalidating the already-open slave.
Adjacent canaries around the four-byte arguments are compared. A deliberately
wrong direction on a well-formed private PTY request must return `ENOTTY`
without changing the argument or canaries.

Run with an exact pinned checkout, a Linux x86-64 LP64 host compiler and a
working unprivileged `/dev/ptmx`:

```sh
python3 -I -B tools/linux_pty_ioctl_oracle.py --repo .upstream/linux
```

The probe fails rather than silently skipping if the Linux PTY fixture cannot
run. This is a reference for four specific commands, not a HeptaKernel guest
test, a complete ioctl inventory, a compat-ABI check, or a replacement for any
whole-kernel acceptance gate.
