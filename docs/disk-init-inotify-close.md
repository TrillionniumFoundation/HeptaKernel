# Inotify close events

The [frame hook](../src/disk_init_inotify_close.inc.hepta)
records the target, open mode and reference count before
`close` releases the descriptor. It sends a notification only
after the call succeeds and the last alias of that open file
description closes.

Writable file descriptions generate `IN_CLOSE_WRITE` even if
there was no data transfer. Read-only opens generate
`IN_CLOSE_NOWRITE`. Duplicate descriptors share this lifetime.
A one-shot close watch produces the selected close event followed
by `IN_IGNORED`. Failed closes have no effect on the subscription.

This hook covers explicit x86-64 `close` (3). Replacement by
dup2 or dup3, close_range, process exit and exec-time closure
remain outside the close notification path. The queue and file
limits of the earlier profiles continue to apply.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_inotify_close.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/inotify_close
python3 -I -S -B tests/check_disk_init_event_stack.py build/inotify_close/guest.elf
~~~

The [campaign](../tests/test_disk_init_inotify_close.py) compares
read-only, write-only and read/write opens with Linux. It covers
closing either alias first, a single unaliased close, filtering
by mode, one-shot retirement and explicit removal. Both virtual
boards verify the output page and replay the saved state.
Full Linux acceptance remains on hold.
