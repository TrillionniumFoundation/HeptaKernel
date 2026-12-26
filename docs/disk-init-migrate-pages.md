# Migration requests in the one-node profile

The [migrate_pages provider](../src/disk_init_migrate_pages.inc.hepta)
extends [home_node](disk-init-home-node.md) with syscall 256.
It reads the old and new node masks in order, then checks the
process ID and target permissions. Maxnode includes the endpoint.
A null mask or maxnode of one supplies an empty set. The profile
admits up to 1024 node bits with zero padding to one page. A
nonzero bit beyond that range is invalid.

The unprivileged task can select node zero as its only destination.
An empty destination is invalid and a destination outside its
allowed set fails with EPERM. A valid request returns zero
unmigrated pages. Every page already resides on the sole node,
so migration between physical nodes and access to other processes
remain outside this profile. Defaults and full Linux acceptance
are unchanged.

See the [Linux implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mempolicy.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_migrate_pages.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/migrate_pages
~~~

The [campaign](../tests/test_disk_init_migrate_pages.py) checks
mask bit boundaries, all input offsets and fault priority.
An unprivileged single-node Linux child compares 216 calls and
the complete user mapping. PC and Q35 each check 17 results,
the full page and saved replay.
