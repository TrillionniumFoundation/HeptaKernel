# Page location and same-node move requests

The [move_pages provider](../src/disk_init_move_pages.inc.hepta)
extends [mbind](disk-init-mbind.md) with syscall 279. The initial
task can query its populated private data page or request node
zero, where the page already resides. Missing low addresses and
addresses beyond the user limit receive EFAULT in their status
entries. Other user mappings receive EOPNOTSUPP per entry. The
provider checks flags, privilege and PID before importing any
pointer arrays.

Queries snapshot up to sixteen pointers before writing statuses.
This preserves ordering when the two arrays overlap. A later
input fault leaves completed batches visible. A query can expose a
partial final status during a copy fault. Explicit destinations
are read one at a time and use complete four-byte status stores.
An offline destination stops the operation with ENODEV.

The reference is [Linux mm/migrate.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/migrate.c).
Moving physical pages between NUMA nodes, accessing other processes
and querying arbitrary mappings remain outside this profile.
Default images and full Linux acceptance are unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_move_pages.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/move_pages
~~~

The [campaign](../tests/test_disk_init_move_pages.py) exercises
all destination offsets, overlapping arrays, partial batches,
offline nodes and privilege checks. A single-node Linux child
compares 139 direct calls and complete mapped pages. PC and Q35
each check 15 returns and the user page, then replay both traces.
