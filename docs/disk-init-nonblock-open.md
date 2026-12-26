# Open-time nonblocking status

The [nonblocking open profile](../src/disk_init_nonblock_open.inc.hepta)
extends [file status flags](disk-init-file-status.md) to open, openat
and openat2. Existing regular files, named creation and O_TMPFILE use
the same nonblocking state. The profile preserves the access check and
the low-level VFS packet layout by passing only the canonical flags to
those operations.

The handler first checks the original flags and open_how fields. An
accepted open returns a descriptor whose table entry identifies the
open file description. Only then can the handler set the corresponding
word in [122160, 122224). Permission errors, invalid flags and failed
allocations leave those words alone. Duplicate descriptors continue
to share the bit, while independent opens get their own state.

The supported files are the bounded regular RAM files in the existing
namespace. No device readiness or blocking I/O is implemented. The
default image and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_nonblock_open.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/nonblock-open
~~~

The [campaign](../tests/test_disk_init_nonblock_open.py) checks full
frames and guest memory, all 512 umasks and invalid flag combinations.
Linux comparisons include status changes via aliases, mode, truncation,
close-on-exec and link counts. PC and Q35 exercise anonymous publication,
unlinked handles, independent opens, close_range and descriptor reuse.
The cumulative openat2 check opts into the new success case only when
the selected profile supports it.
