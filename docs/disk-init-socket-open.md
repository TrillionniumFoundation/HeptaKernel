# Unconnected UNIX stream sockets

The [event provider](../src/disk_init_socket_open.inc.hepta)
adds socket (41) for AF_UNIX and SOCK_STREAM, with protocol zero
or AF_UNIX. SOCK_NONBLOCK and SOCK_CLOEXEC use the existing file
status and descriptor fields. A newly created socket owns one
anonymous inode slot and an open file description with read and
write access. Last close allows slot reuse.

Unconnected streams have no peer. Getsockname returns the
unnamed address, getpeername reports ENOTCONN, and sending
returns ENOTCONN. A nonempty read or recvfrom reports EINVAL.
Poll includes POLLHUP, write readiness and, after receive
shutdown, read readiness and POLLRDHUP. The existing socket
options and fstat paths apply to these endpoints as well.

This layer does not connect, name or listen on an endpoint.
Other socket families and types remain outside the profile.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_open.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_open
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_open/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_open.py) checks
the two free slot choices with four flag combinations and all
shutdown modes. The Linux child compares both address queries,
empty and nonempty I/O, poll, socket options and descriptor flags.
PC and Q35 verify aliases, identity, release and reuse with
saved guest replay. Full Linux acceptance remains on hold.
