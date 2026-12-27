# Vectored event counter I/O

The [event_vectors provider](../src/disk_init_event_vectors.inc.hepta)
extends [anonymous counters](disk-init-event-counter.md) with
readv and writev. Ordinary descriptors retain their previous path.

A read scatters a single 64-bit result across the vectors.
The provider resolves all eight byte destinations before the
first output store, including when an earlier write aliases a
later iovec. A successful read drains the counter or takes one
unit in semaphore mode. A write processes whole eight-byte
segments and returns the successful byte count if a subsequent
segment fails. Both paths validate the vector table inside the
user page before accessing entries.

The single-page limit admits up to 256 entries. Requests that
would block remain unsupported. This profile has no event
readiness, asynchronous wait or positioned vector transfers.
Full Linux acceptance remains unchanged.

See [Linux fs/eventfd.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventfd.c)
and [the writev fallback loop](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/read_write.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_event_vectors.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/event_vectors
~~~

The [campaign](../tests/test_disk_init_event_vectors.py) checks
8,779 hosted frames and 204 Linux comparisons, including scalar
reads of each final count. PC and Q35 each check 14 calls, vector
aliasing, the full page and replay of the saved guest image.
