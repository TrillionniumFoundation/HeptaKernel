# Private task resources

The [resource provider](../src/disk_init_private_resources.inc.hepta)
extends [task policies](disk-init-task-policy.md) with the
single-task cases of unshare (272) and descriptor checks for
setns (308).

The guest already owns its files, filesystem state, signal
handlers and address space. It has no other threads or shared
semaphore adjustment list. Unsharing combinations of these six
resource classes preserves their contents. CLONE_FILES checks
the open file graph before returning. Unknown flags fail with
EINVAL. A recognized namespace creation request returns
EOPNOTSUPP.

The descriptor table can contain regular files, which setns
rejects with EINVAL. Closed and invalid descriptors return EBADF.
The profile does not create or enter namespaces, implement
namespace descriptors or provide a shared-resource copy path.
The default build and full Linux acceptance remain unchanged.

See Linux [kernel/fork.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/fork.c)
and [kernel/nsproxy.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/nsproxy.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_private_resources.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/private_resources
~~~

The [campaign](../tests/test_disk_init_private_resources.py)
checks 4,229 frames and 375 Linux comparisons. Its child uses
only private resources and ordinary descriptors. PC and Q35
each verify 22 calls, including shared offsets after duplication,
full-page output and saved replay.
