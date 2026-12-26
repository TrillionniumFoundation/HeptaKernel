# CPU queries in the single-BSP disk-init profile

The [HIA route](../src/disk_init_cpu_queries.inc.hepta) handles four x86-64
queries after the existing frame and process checks. The single-vCPU fixture
has logical CPU 0, NUMA node 0 and one runnable task with PID 1.

| Number | Query | Behavior |
| --- | --- | --- |
| 309 | getcpu | Independently store the 32-bit CPU and node if their pointers are nonzero. An invalid first destination still permits the second store. Either failure returns EFAULT. |
| 204 | sched_getaffinity | Require a valid byte length, then PID 0 or 1, then a complete output word. Write a mask containing bit 0 and return eight bytes. |
| 146 | sched_get_priority_max | Return 99 for FIFO and RR, zero for NORMAL, BATCH, IDLE, DEADLINE and EXT. |
| 147 | sched_get_priority_min | Return one for FIFO and RR, zero for the other recognized policies. |

Both priority queries return EINVAL for unknown policy values, including 4.
The values describe the Linux policy-number interface. The kernel does not
gain policy switching or real-time scheduling from these queries. The
affinity length check uses the low 32 bits of the bit count, so a byte count
of 2^29 fails even though the supplied length is word-aligned.

The reference is the [pinned getcpu implementation](../tests/linux_reference/getrusage_values_locked/kernel/sys.c)
and the Linux 7.3.4
[scheduler syscalls](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/syscalls.c),
[policy IDs](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/sched.h)
and [priority limits](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/sched/prio.h).

## Reproduction

```sh
python3 -I -S -B tests/test_disk_init_cpu_queries.py \
  --compiler /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/cpu-query-guest
```

The [builder](../tools/build_disk_init_cpu_queries.py) extends the credential,
uname and resource-query bridge using the retained runtime102 objects and a
fresh output directory. [Full-frame tests](../tests/test_disk_init_cpu_queries.py)
passed 5,466 cases. Forty Linux checks covered policy bounds, getcpu return
and store behavior, and affinity length errors. The host had nine allowed CPUs
and returned a 32-byte affinity mask for a large request. Its CPU numbers
and affinity width were excluded from the one-CPU profile comparison.

PC and Q35 each executed 31 returning requests and an exit. Complete user
pages, fault records, exit state and saved QMP readback passed. SMP topology,
task migration, CPU hotplug, mutable affinity, other processes, arbitrary
user mappings and default image adoption remain open.
