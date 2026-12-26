# Native thread-address registration

The [thread-address provider](../src/disk_init_thread_addresses.inc.hepta)
extends [CPU scheduling](disk-init-scheduler-cpu.md). The live task
has a native robust-list pointer at offset 122376 and a clear-child-TID
pointer at 122384. Both fields retain all 64 bits. Registration does
not access the memory addressed by either value.

| x86-64 call | Operation |
| --- | --- |
| set_tid_address (218) | Store the clear address and return the caller's TID |
| prctl (157), PR_GET_TID_ADDRESS (40) | Write the current clear address to the requested word |
| set_robust_list (273) | Require an exact 24-byte native head size and register the pointer |
| get_robust_list (274) | Resolve the calling task, then write the native size followed by the head |

The frame selector reads the prctl option from RDI. It continues to use
RSI for fcntl and ioctl commands. Existing name operations keep their
original route. On a robust-list query the length store can succeed even
when the subsequent head store faults. Overlapping stores follow the same
order. Both outputs must individually fit the 4 KiB page.

The single-task profile covers address registration and queries.
It excludes cross-process access, compat layouts, robust-futex owner-death
processing and shared-address-space wakeups at exit. The default image
and full Linux acceptance remain unchanged. References include
[Linux robust-list calls](https://github.com/torvalds/linux/blob/v6.18/kernel/futex/syscalls.c),
[set_tid_address](https://github.com/torvalds/linux/blob/v6.18/kernel/fork.c)
and [prctl](https://github.com/torvalds/linux/blob/v6.18/kernel/sys.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_thread_addresses.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/thread-addresses
~~~

The [campaign](../tests/test_disk_init_thread_addresses.py) checks
guarded state, exact size validation, tagged arguments, PID lookup,
overlap and partial success. A Linux child registers a self-linked empty
head and a private TID word, checks output boundaries, then restores both
original addresses. It needs Linux support for PR_GET_TID_ADDRESS. PC
and Q35 compare 21 returns and the full user page before replay.
