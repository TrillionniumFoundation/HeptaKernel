# A memory policy for the private data mapping

The [mbind provider](../src/disk_init_mbind.inc.hepta) extends
[mempolicy](disk-init-mempolicy.md) with x86-64 syscall 237.
Task bytes 122752 through 122759 hold the mapping policy. Task
policy and mapping policy are independent. The two address forms
of get_mempolicy now report the bound mode or node and its mask.
Removing a binding restores the default mapping policy.

Mode and input mask validation precede range changes. The provider
checks start alignment, flags, empty ranges and overflow. Strict
checking can fail with EIO when an implicit local policy has an
empty input mask. MOVE_ALL requires a privilege the guest lacks.
All accepted policies resolve to node zero, where the private page
already resides. Placement on distinct nodes, migration between
nodes, other mappings, mode flags and multi-page changes remain
outside this profile. Defaults and full Linux acceptance remain
unchanged.

See the Linux [implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mempolicy.c)
and [UAPI](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/mempolicy.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_mbind.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mbind
~~~

The [campaign](../tests/test_disk_init_mbind.py) checks unaligned
inputs, output aliases and incompatible flags. The single-node
Linux child compares 818 calls, repeatedly checking a separate task
policy while rebinding a populated private mapping. PC and Q35 each
check 32 results and the complete page, then replay both observations.
