# Abstract local stream connection

The [connection profile](../src/disk_init_socket_connect.inc.hepta)
adds connect (42), successful accept (43) and accept4 (288) on a
live abstract AF_UNIX stream listener. A matching name includes
all bytes of the abstract address and the supplied length. A
missing target or non-listening socket returns ECONNREFUSED.
A second connect on that stream returns EISCONN.

The pending endpoint belongs to the listener generation. It
makes poll report readable on the listener and allows the client
to send before acceptance. The accepted endpoint shares that
stream while owning its own open file description. Allocation
runs through the existing versioned descriptor graph. Failed
allocation leaves the pending endpoint intact. A bad peer address
copyout consumes the connection without publishing a descriptor.
A valid accept4 sets NONBLOCK and CLOEXEC independently. Accept
ignores the fourth register and the listener's descriptor flags.

The client uses marker 0x56000000. Data offsets 64 and 2080
hold up to 1888 bytes per direction. Offset 56 holds the pending
listener generation. Offsets 3968 and 3976 hold the length and
bytes of its address so closing the listener preserves the
accepted socket name. Anonymous socket pairs retain their
original 2016-byte queues. No provider ABI or import was added.

The two-slot graph admits one unbound client and one abstract
listener. Pathname sockets, bound clients, blocking waits,
multiple queued clients, closing the client before acceptance
and Linux reset delivery on unread data remain outside this
profile. Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_connect.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_connect
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_connect/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_connect.py) checks
both slot assignments and compares a separate Linux process
against the expected transitions. It covers truncation, faults,
rejected connections, independent flags, readiness and both
queues at capacity. PC and Q35 exercise pre-accept data, close
the listener, check both names and verify bidirectional traffic
and EOF. Each saved state is replayed.
