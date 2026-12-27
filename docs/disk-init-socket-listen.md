# Abstract UNIX stream listeners

The [listener layer](../src/disk_init_socket_listen.inc.hepta)
adds listen (50) to bound AF_UNIX sockets. It requires a saved
abstract name before the first listen request. Repeated calls
update the requested backlog. The existing metadata provider
stores the unsigned backlog clamped to 4096 plus one, leaving
zero to distinguish a socket that has never listened.

Listeners advertise SO_ACCEPTCONN through every descriptor
alias. An idle listener has no read or write readiness. After
receive shutdown, poll reports read readiness and POLLRDHUP.
Full shutdown also reports POLLHUP. Connected stream pairs retain
their previous behavior. This layer covers entry to the listening
state. Connection requests, pending connections and acceptance
are outside this profile.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_listen.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_listen
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_listen/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_listen.py) checks
both slots, blocking and nonblocking creation, repeated listen
with signed boundary values, shutdown, four poll masks,
SO_ACCEPTCONN and retention of the bound address. PC and Q35
exercise the transition through a duplicate and replay results.
Full Linux acceptance remains on hold.
