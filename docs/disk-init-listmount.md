# Mount enumeration

The [listmount provider](../src/disk_init_listmount.inc.hepta)
extends the [pathname profile](disk-init-file-attr-path.md) with
x86-64 syscall 458. The guest has one mounted RAM filesystem. Its
unique ID is 2147483649 and its local mount namespace ID is 1.
The read-only boot image is outside this user namespace.

LSMT_ROOT enumerates that mount. Iteration resumes strictly after
the cursor, or strictly before it with LISTMOUNT_REVERSE. An
explicit parent ID lists descendants and excludes the parent.
The provider validates request sizes, optional namespace bytes,
zero extension, cursor and count limits. It checks an explicit
namespace descriptor against the existing file graph, which only
contains regular files. A complete eight-byte slot is required to
publish an ID. Mount mutation, foreign namespaces, faulting partial
writes, the default build and full Linux acceptance remain outside
this profile.

See Linux [fs/namespace.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/namespace.c)
and [include/uapi/linux/mount.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/mount.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_listmount.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/listmount
~~~

The [campaign](../tests/test_disk_init_listmount.py) sweeps
offsets, request sizes, namespace selectors and both traversal
directions. The Linux child checks 159 calls. It requests at
most one result and verifies that each returned host ID lies in
the unique ID range before mapping that ID to the guest ID. PC
and Q35 each verify 17 calls, full-page output and saved replay.
