# Initial namespace enumeration

The [listns provider](../src/disk_init_listns.inc.hepta)
extends [statmount](disk-init-statmount.md) with x86-64 syscall
470. The single-task guest exposes only the eight Linux initial
namespace identities. No namespace can be created, reparented
or joined. The identities describe visibility and ownership in
this profile. They do not imply support for every subsystem.

The guest lists IDs in ascending order. A single type uses its
own cursor order. Mixed types and owner filters advance in the
common or owned order before filtering. The initial user
namespace owns the other seven namespaces. The provider checks
the 32-byte request, zero extension, count, flags and each output
slot. A fault preserves the complete IDs already copied.

This profile assigns Linux MNT_NS_INIT_ID (8) to both mount
queries. Earlier profiles keep their local ID (1). To compare
statmount in this profile, use `--linux-child-init`. The shared
workload registry chooses the matching expectations automatically.

See Linux [kernel/nstree.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/nstree.c)
and [include/uapi/linux/nsfs.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/nsfs.h).
The default build and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_listns.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/listns
~~~

The [campaign](../tests/test_disk_init_listns.py) checks 11,797
frames and 318 Linux comparisons. Its Linux child requires a
host with visibility into all eight initial namespaces. PC and
Q35 each verify 18 calls, full-page output and saved replay.
