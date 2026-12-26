# Native capability records for the fixed task

The [capability provider](../src/disk_init_capabilities.inc.hepta)
extends [futex vectors](disk-init-futex-vector.md) with x86-64 capget
(125) and capset (126). The single task uses the fixed identity from
[credential queries](disk-init-credential-queries.md). Its effective,
permitted and inheritable capability sets are empty, consistent with
the existing permission checks.

The provider accepts version 1 with one 12-byte data record and
versions 2 and 3 with two records. For an unknown version it writes
version 3 back to the header. A capget probe with no data pointer can
then return success. A query with a data pointer checks the PID before
clearing the admitted output. The capset path permits the current
task's existing empty sets and refuses requests for additional
capabilities. Bits above CAP_LAST_CAP (40) are ignored.

The profile has no privileged task, user namespace translation,
per-executable capability grants or changes to another task. Headers
and data must fit their respective ranges within the user page.
The default image and full Linux acceptance remain unchanged. Reference
paths include the pinned Linux
[capability syscalls](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/capability.c)
and [UAPI header](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/capability.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_capabilities.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/capabilities
~~~

The [campaign](../tests/test_disk_init_capabilities.py) checks every
bit of the three sets, both record widths, overlapping buffers and
version writeback. The Linux comparison runs in a child with empty
capability sets and checks that they remain empty. PC and Q35 compare
20 returns and the complete user page before replay.
