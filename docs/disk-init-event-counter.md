# Anonymous event counters

The [event counter provider](../src/disk_init_event_counter.inc.hepta)
implements x86-64 eventfd (284), eventfd2 (290) and scalar
read and write on the resulting descriptors. EFD_SEMAPHORE
reads take one unit. Ordinary reads drain the counter.
Writes accept one 64-bit value and reserve UINT64_MAX for
overflow. EFD_NONBLOCK returns EAGAIN on an empty read or
an overflowing addition. A failed output copy after a successful
decrement leaves the decrement in effect.

Object 102 allocates a real anonymous entry through the existing
[file descriptor graph](disk-init-memfd.md). Its marker word
is 0x40000000 or 0x40000001, depending on semaphore mode.
The first eight private data bytes hold the count. Duplicates
share both the count and file status. EFD_CLOEXEC belongs to
the individual descriptor. The ordinary last-close path retires
the anonymous slot. Object 103 selects only matching counter
descriptors for the new I/O path. Positional scalar operations
return ESPIPE and a valid lseek returns zero.

The bounded graph needs a free anonymous inode and a descriptor.
The guest frees an existing name before allocation. Blocking
waits return EOPNOTSUPP. Event readiness, vectored operations,
notification callbacks and full anonymous-inode metadata are
outside this profile. Full Linux acceptance remains unchanged.

See [Linux fs/eventfd.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventfd.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_event_counter.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/event_counter
~~~

The [campaign](../tests/test_disk_init_event_counter.py) checks
9,571 hosted frames and 152 Linux comparisons. Both PC and Q35
run 37 calls including duplication, consumption by aliases, limits,
reuse after the last close and close_range. Each checks the full
page and replay.
