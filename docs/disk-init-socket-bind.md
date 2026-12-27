# Abstract AF_UNIX addresses

The [socket binding layer](../src/disk_init_socket_bind.inc.hepta)
adds bind (49) to standalone AF_UNIX stream sockets. The existing
metadata provider handles binding. It uses the same fixed
descriptor and inode layout as the event provider. The event
provider extends getsockname to report the saved address and
its full length on a truncated read. The six-object graph,
imports and exports remain unchanged.

Names begin with a zero byte and use the supplied length,
including embedded and trailing zeros. The two available socket
slots compare live names byte for byte. Rebinding a socket
returns EINVAL. A matching name held by another live description
returns EADDRINUSE. Closing one alias preserves the binding until
the last descriptor is released.

The explicit abstract name range is 3 through 110 bytes including
the two-byte family. Each standalone endpoint stores the length
at data offset 56 and the bytes at offset 64. This layer excludes
filesystem paths, automatic name selection, binding already
connected pairs, listeners and connection establishment.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_bind.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_bind
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_bind/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_bind.py) checks
every supported length against the page boundary. Linux children
use process-specific names to exercise collisions, near matches,
repeated binding, truncated copies and error ordering. PC and Q35
verify release after the last alias and reuse of an embedded-zero
name, then replay the saved result.
Full Linux acceptance remains on hold.
