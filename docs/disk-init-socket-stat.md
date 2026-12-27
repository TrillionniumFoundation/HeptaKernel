# Socket endpoint stat

The [event provider](../src/disk_init_socket_stat.inc.hepta)
handles x86-64 fstat (5) for descriptors attached to the existing
anonymous stream pair marker. It delegates other descriptors to
the earlier path. A socket no longer reports the internal pipe
mode via fstat.

The two endpoints have separate inode numbers and share the
socket filesystem device. Duplicates share an endpoint identity.
The 144-byte result reports S_IFSOCK with permissions 0777, one
link, a 4096-byte block size and zero file length even with
unread payload. The bounded profile uses device 10 and inode
numbers 12 through 15 according to pair slot and endpoint. They
can be reused after a pair is released. The initial task owns
both endpoints with uid and gid zero.

This layer handles descriptor fstat only. Empty-path newfstatat
and statx continue to use their earlier backing inode paths.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_socket_stat.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/socket_stat
python3 -I -S -B tests/check_disk_init_event_stack.py build/socket_stat/guest.elf
~~~

The [campaign](../tests/test_disk_init_socket_stat.py) checks
all output offsets near the 144-byte limit. A Linux child checks
the raw struct against fstat and the caller's effective IDs before
normalizing device, inode and owner fields. Both boards check
duplicate and peer-close behavior with saved state replay.
Full Linux acceptance remains on hold.
