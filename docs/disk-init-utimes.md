# Explicit regular file timestamps

The [utimes extension](../src/disk_init_utimes.inc.hepta) adds four
x86-64 interfaces to the [hard link profile](disk-init-hardlinks.md).

| Number | Operation | User record |
| ---: | --- | --- |
| 132 | utime | Two signed seconds |
| 235 | utimes | Two seconds and microseconds pairs |
| 261 | futimesat | Two seconds and microseconds pairs |
| 280 | utimensat | Two seconds and nanoseconds pairs |

The provider handles regular paths, descriptor-relative forms with
AT_FDCWD, null pathnames for futimesat and utimensat on open files,
and AT_EMPTY_PATH with an empty string for utimensat. The two records
are copied and validated before either timestamp changes.
UTIME_OMIT preserves the corresponding field. As in
[Linux fs/utimes.c](https://github.com/torvalds/linux/blob/v6.18/fs/utimes.c),
two omitted fields return success without resolving the pathname.
Invalid microsecond or nanosecond values return EINVAL.

## Storage and reporting

Two 32-byte records occupy [119616, 119680) in the task context.
Each inode stores access seconds, access nanoseconds, modification
seconds and modification nanoseconds as four 64-bit words. The
metadata path borrows this range separately from permissions. Regular
stat, fstat, newfstatat and statx report both fields. The staged fstat
path uses the same encoder. Hard links and descriptor aliases observe
the same timestamps. An unlinked but open inode retains its record.
Reusing the extent resets both fields, including allocations through
O_TMPFILE and memfd_create.

No real-time clock is available to this profile. Requests for current
time through a null time array or UTIME_NOW return EOPNOTSUPP on
a valid regular file. Automatic access and modification time updates,
change times and directory timestamps remain outside this profile.
The default boot and full-kernel acceptance status are unchanged.

## Verification

~~~sh
python3 -I -S -B tests/test_disk_init_utimes.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/utimes
~~~

The [campaign](../tests/test_disk_init_utimes.py) checks unaligned
records, page boundaries, signed and wide seconds, fractional limits,
old field preservation, error ordering and metadata byte layouts.
Its Linux child compares actual file timestamps at nanosecond precision.
PC and Q35 exercise path, hard link, alias lifetime, descriptor-only
updates, omitted fields and extent reuse with whole-page replay.
