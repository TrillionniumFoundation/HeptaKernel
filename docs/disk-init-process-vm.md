# Self-directed process memory vectors

The [process memory provider](../src/disk_init_process_vm.inc.hepta)
adds x86-64 process_vm_readv (310) and process_vm_writev (311) to
the [childless profile](disk-init-child-processes.md). The only
target is the current task, PID 1. Both vectors refer to that task's
4096-byte user page. A nonempty transfer to any absent PID returns
ESRCH. There is no cross-task access.

The provider checks flags, imports the local vector first and stops
on a zero-length local request. It validates canonical local ranges
and imports the remote vector before PID lookup. Each list can have
up to eight 16-byte entries. Larger lists up to IOV_MAX return
EOPNOTSUPP and counts above IOV_MAX return EINVAL. The local count
uses the 32-bit import_iovec argument and the remote count uses the
full unsigned long.

Both lists are copied to task bytes 122432 through 122687 before
payload writes. Those bytes must be zero on entry and are cleared
after use, including failed imports. A transfer can overwrite later
descriptors without changing the active request. The cursors advance
independently through empty and unequal segments. A user-page fault
after progress returns the byte count already copied. The byte loop
runs forward and makes no additional guarantee for overlapping
payloads. Default images and full Linux acceptance remain unchanged.

The pinned Linux reference paths are
[process memory transfers](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/process_vm_access.c)
and [iovec import](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/iov_iter.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_process_vm.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/process_vm
~~~

The [campaign](../tests/test_disk_init_process_vm.py) compares full
guarded frames, task bytes and user memory. Linux comparisons use
only the child process's own PID and arrays. PC and Q35 verify
15 return values and the full page, then replay both observations.
