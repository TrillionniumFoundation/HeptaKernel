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

### Isolated Linux address space

The call acts on a whole process. Running the comparison in a loaded
Python interpreter produced a positive count of one on two of 32 trials
on the one-node test host. Both failures had a source mask including
node 1 and a destination mask selecting node 0. This difference remains
relevant for processes with unrelated mappings.

The Linux comparison now runs in a separate static x86-64 program with
a page at the guest test address. It receives all four arguments and
4096 input bytes, makes syscall 256, then returns the raw result and
all 4096 output bytes. The test compares every byte and the exact
return value. The expected result and vector inventory are unchanged.
There is no retry or translation of positive counts to zero.

The isolated process passed 96 complete runs of the 216 vectors against
the inotify-watch image, for 20,736 Linux comparisons. This host-only
fixture uses the system assembler and linker via cc. It is excluded
from the guest link. Reproduce one run with the built provider library.

~~~sh
python3 -ISB tests/test_disk_init_migrate_pages.py --linux-child "$BUILD/providers.so"
~~~
