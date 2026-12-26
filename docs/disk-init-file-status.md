# Nonblocking status on open file descriptions

The [file status profile](../src/disk_init_file_status.inc.hepta) builds
on the [owner and lifetime hint profile](disk-init-fcntl-owner.md).
It shares one nonblocking setting across duplicate descriptors and keeps
independent opens separate. This profile covers mutable regular files,
including anonymous and published temporary files.

F_GETFL reports O_NONBLOCK alongside access mode, O_APPEND, O_LARGEFILE
and any O_TMPFILE status. F_SETFL updates O_APPEND and O_NONBLOCK together.
O_DIRECT and O_NOATIME requests return EOPNOTSUPP. FIONBIO reads a four-byte
integer from the guest, enables nonblocking status for any nonzero value
and preserves the append setting. Short reads at the page boundary fail
with EFAULT.

The eight words in [122160, 122224) hold the nonblocking bits. The prior
description layout still uses a dedicated append field and increments
its generation only for an append change. A failed generation check
leaves both fields intact. Final close, descriptor replacement and
close_range clear the nonblocking bit when the last alias goes away.

This profile does not accept O_NONBLOCK at open time or implement
blocking devices. The default image and full Linux acceptance remain
unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_file_status.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/file-status
~~~

The [campaign](../tests/test_disk_init_file_status.py) checks the
complete saved frame, user page and task state. It compares fcntl and
ioctl results against Linux and replays the saved PC and Q35 observations.
