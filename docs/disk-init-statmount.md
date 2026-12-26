# Mount attributes

The [statmount provider](../src/disk_init_statmount.inc.hepta)
extends [mount enumeration](disk-init-listmount.md) with x86-64
syscall 457. Requests can refer to the guest mount by unique ID
or to a regular file by an open descriptor with STATMOUNT_BY_FD.
Both routes use the same mount identity and namespace checks.

The supported mask is 0x107f. The private root mount has no
propagation peers, device 0:1, magic 0x484b4653, type hkfs and
namespace ID 1. Its root and mount point are both /. The result
contains the requested fixed fields and an optional string table.
Short fixed buffers receive only the fitting prefix. A request
for strings needs space for the whole table after the 512-byte
header. The provider requires all output bytes to be mapped.

See Linux [fs/namespace.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/namespace.c)
and [include/uapi/linux/mount.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/mount.h).
Other mount fields, additional mounts, foreign namespaces,
partial writes on fault, the default build and full Linux
acceptance remain outside this profile.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_statmount.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/statmount
~~~

The [campaign](../tests/test_disk_init_statmount.py) checks
6,628 frames and 330 direct Linux comparisons. Host mount fields
and paths come from the descriptor of the test file. The Linux
child checks field selection, short copies, string ordering and
ID lookup against that mount. PC and Q35 each verify 16 calls,
full-page output and saved replay.
