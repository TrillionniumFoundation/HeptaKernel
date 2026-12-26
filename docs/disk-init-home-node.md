# Home node for the private mapping policy

The [home_node provider](../src/disk_init_home_node.inc.hepta)
extends [move_pages](disk-init-move-pages.md) with x86-64
set_mempolicy_home_node (450). A successful request assigns node
zero to a binding or preferred-many policy. Task bytes 122760
through 122767 distinguish an assigned home from the initial state.
A successful replacement through mbind clears that assignment.
A failed replacement leaves it intact.

The call rejects unaligned addresses, offline nodes, nonzero flags
and end overflow with EINVAL. An empty interval succeeds after
argument validation. An unmapped low interval or an unbound data
page yields ENOENT. Other modes and intervals beyond the fixed
mapping remain unsupported. The topology has only one possible
home, so selection cannot redirect allocation to another node.
Default images and full Linux acceptance remain unchanged.

See the [Linux implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mempolicy.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_home_node.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/home_node
~~~

The [campaign](../tests/test_disk_init_home_node.py) checks the
mode and home assignment after every frame. A single-node Linux
child compares 585 calls and the complete mapping. PC and Q35
each check 22 results and the user page, then replay both traces.
