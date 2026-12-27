# Opening a tree with an optional attribute argument

The optional open_tree_attr profile handles x86-64 syscall 467 in the
[HIA metadata provider](../src/disk_init_open_tree_attr.inc.hepta).
A null attribute pointer and zero size select the same non-cloning
[open_tree](disk-init-open-tree.md) path descriptor for the RAM root.
A null pointer with a nonzero size returns EINVAL before the pathname
lookup. For a supplied pointer, a valid path is required before checking
the structure size.

The task has no effective capabilities. Sizes below 32 bytes return
EINVAL and sizes above one page return E2BIG. For a size within these
bounds, the request to set mount attributes returns EPERM. This path
does not read the protected attribute payload or change the mount.
Cloning and new mount namespaces remain unsupported.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_open_tree_attr.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/open-tree-attr
python3 -I -S -B tests/check_disk_init_directory_stack.py build/open-tree-attr/guest.elf
~~~

The [tests](../tests/test_disk_init_open_tree_attr.py) check all
structure lengths from zero to one page, oversized 64-bit lengths,
invalid paths, descriptors relative to an existing root and descriptor
flags. Linux comparisons use zero-filled attributes and skip the
capability-denial cases if the child has CAP_SYS_ADMIN. The PC and Q35
workload tests size boundaries, a successful null-attribute reference,
an empty-path reference, directory metadata and descriptor cleanup.
