# Idle UNIX listener acceptance

The [control split](../src/disk_init_socket_accept.inc.hepta)
moves address and SOL_SOCKET handling from the event unit into
the existing metadata unit. The event unit retains queue I/O,
shutdown and readiness. The existing six provider entry points,
imports and public ABI remain in place. The builder verifies
the exact parent inputs before moving any definitions.

Accept (43) and accept4 (288) distinguish missing descriptors,
non-sockets and sockets outside the listening state. Invalid
accept4 flags return EINVAL. An idle nonblocking listener returns
EAGAIN without allocating a descriptor or accessing the address
buffer. SOCK_NONBLOCK in accept4 applies to the requested child.
It cannot make an idle blocking listener complete immediately,
so a wait of that kind returns EOPNOTSUPP.

This stage covers admission and idle listeners only. It does not
create connections, supply a pending client or return a connected
descriptor. No successful acceptance is claimed by this layer.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_accept.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_accept
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_accept/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_accept.py) compares
idle nonblocking listeners with Linux, including every flag bit,
ignored register contents on accept, address preservation and
SO_ACCEPTCONN. PC and Q35 exercise a duplicate listener, close
the original reference and replay the saved guest state.
Full Linux acceptance remains on hold.
