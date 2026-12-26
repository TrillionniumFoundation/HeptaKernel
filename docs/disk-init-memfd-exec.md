# Execution seals on RAM-backed memfd handles

The [execution seal profile](../src/disk_init_memfd_exec.inc.hepta)
extends [growth seals](disk-init-memfd-grow.md) with MFD_NOEXEC_SEAL
and F_SEAL_EXEC. It reuses the per-inode markers, shared file graph and
write guard. MFD_NOEXEC_SEAL starts the file at mode 0666 with
F_SEAL_EXEC and allows further seals. MFD_EXEC and MFD_NOEXEC_SEAL
together return EINVAL.

Adding F_SEAL_EXEC to an executable file also sets F_SEAL_SHRINK,
F_SEAL_GROW, F_SEAL_WRITE and F_SEAL_FUTURE_WRITE. A file without
execute bits keeps its current size and write policy. Once sealed,
fchmod and empty-path fchmodat2 refuse changes to any execute bit
with EPERM. Other mode changes remain possible. See the Linux
[memfd](https://github.com/torvalds/linux/blob/v6.18/mm/memfd.c) and
[shmem](https://github.com/torvalds/linux/blob/v6.18/mm/shmem.c)
implementations.

The profile assumes the default namespace policy for executable
memfds. It leaves namespace sysctl controls, hugetlb files and
executable mappings outside the current RAM file model. The default
image and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_memfd_exec.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/memfd-exec
~~~

The [campaign](../tests/test_disk_init_memfd_exec.py) compares all
512 ordinary permission modes on both file slots with a Linux child
using raw system calls. Each frame checks all three guarded buffers.
PC and Q35 check 39 returns, three stat records, descriptor aliases,
write and resize denial, final close and reuse. Both boards replay
the recorded run and compare the complete 4 KiB page.
