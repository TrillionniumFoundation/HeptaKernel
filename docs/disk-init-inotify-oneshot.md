# One-shot inotify watches

The [HIA extension](../src/disk_init_inotify_oneshot.inc.hepta)
adds `IN_ONESHOT` to the supported regular-file watches.
It records this option with the interest mask and preserves it
when interests are merged with `IN_MASK_ADD`.

Unrelated opens and transfers keep the subscription active. The
first matching operation queues the requested event, removes
the watch and queues `IN_IGNORED` for the same watch number.
Subsequent activity does not produce notifications until a new
watch is installed. Explicit removal of a retired watch returns
`EINVAL`. Existing file and queue bounds remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_inotify_oneshot.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/inotify_oneshot
python3 -I -S -B tests/check_disk_init_event_stack.py build/inotify_oneshot/guest.elf
~~~

The [campaign](../tests/test_disk_init_inotify_oneshot.py)
checks 230 hosted frames and 230 Linux comparisons. It exercises
both inode slots, individual and combined interests, delayed
matches, re-registration, ordered delivery and no duplicate
delivery. PC and Q35 each check 17 returns and replay the guest.
Full Linux acceptance remains on hold.
