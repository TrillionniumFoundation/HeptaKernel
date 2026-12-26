# Memory policy on the single-node task

The [mempolicy provider](../src/disk_init_mempolicy.inc.hepta)
extends [page_locks](disk-init-page-locks.md) with x86-64
set_mempolicy (238) and get_mempolicy (239). Task bytes 122736
through 122743 retain the mode. All memory in this profile belongs
to node zero. A nonempty placement mask must include that node.
The default and local modes have empty masks. A request for preferred
allocation without a node becomes local allocation. Binding,
interleaving, preferred-many and weighted interleaving operate on
the only available node.

A task query observes the current mode, an address query observes
the default policy of the published data page, and a node query
reports node zero for that page or for the next interleave target.
The allowed-memory query reports bit zero. Copyout writes the mode
before the mask. Extended masks clear trailing words before writing
the first word. This ordering also applies to aliases and faults.

Input masks cover one 64-bit word with maxnode up to 65. Wider
input masks, optional policy mode flags, other user mappings and
multiple NUMA nodes remain outside this profile. The node cannot
change under this topology. Migration, placement on distinct nodes
and a complete memory manager remain open. Full Linux acceptance
and default images are unchanged.

See the Linux [implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mempolicy.c)
and [UAPI](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/mempolicy.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_mempolicy.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mempolicy
~~~

The [campaign](../tests/test_disk_init_mempolicy.py) checks
mask widths, overlapping destinations, page boundaries and state
preservation. The Linux child needs a single node zero and support
for weighted interleaving. It compares 358 direct system calls
and the complete mapping. PC and Q35 each check 39 results and
the full page, then replay the saved observations.
