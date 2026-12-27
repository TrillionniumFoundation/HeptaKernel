# UNIX socket pair names

The [event provider](../src/disk_init_socket_names.inc.hepta)
adds x86-64 getsockname (51) and getpeername (52) for anonymous
AF_UNIX pairs. A live endpoint or any duplicate can query the
two-byte AF_UNIX address. A surviving endpoint retains the peer
name after its last remote descriptor closes.

The implementation first distinguishes EBADF from ENOTSOCK. It
imports a signed 32-bit length from the user page, rejects a
negative capacity with EINVAL, stores the full length of two
and copies at most the requested prefix. A zero capacity skips
the address access. The length update precedes the address copy,
including overlapping arguments and a subsequent EFAULT. As in
the existing user page model, crossing the page boundary rejects
the address span as a unit. Named and network sockets remain
outside this profile.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_names.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_names
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_names/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_names.py) verifies
the complete output page and context against a separate model.
A Linux child exercises both endpoints, zero and negative lengths,
truncation, overlap, non-socket and invalid descriptors. PC and
Q35 also test aliases and peer closure with saved state replay.
Full Linux acceptance remains on hold.
