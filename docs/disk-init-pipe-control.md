# Anonymous pipe controls

The [HIA implementation](../src/disk_init_pipe_control.inc.hepta)
intercepts `FIONREAD`, `F_GETPIPE_SZ` and `F_SETPIPE_SZ`
only for a pipe descriptor. The event selector's zero action
continues to request a global claim. The apply action now encodes
one plus the low 32 bits of the command, so all commands retain a
distinct nonzero representation. The descriptor guard delegates
other objects to the existing owners.

`FIONREAD` returns a four-byte count of buffered data on either
endpoint. It supports unaligned output and checks that all four
bytes fit before writing. The query leaves both ring cursors
unchanged. `F_GETPIPE_SZ` reports the actual one-page capacity.
Size requests that round to that same page succeed without changing
the ring. Larger valid requests return `EOPNOTSUPP` since the
backing inode has no second page. Values above 2 GiB return
`EINVAL` as in the Linux pipe-size rounding path.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_pipe_control.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/pipe_control
python3 -I -S -B tests/check_disk_init_event_stack.py build/pipe_control/guest.elf
~~~

The [campaign](../tests/test_disk_init_pipe_control.py)
compares both endpoint views with real Linux pipes first
resized to the same capacity. Hosted checks cover every output
offset in both inode slots. PC and Q35 cover descriptor duplication,
partial reads, both control families, faults, close and replay.
Full Linux acceptance remains on hold.
