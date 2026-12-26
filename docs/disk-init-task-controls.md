# Persistent task controls in the disk-init guest

The [HIA route](../src/disk_init_task_controls.inc.hepta) implements x86-64
umask (95) and prctl (157) options PR_SET_NAME and PR_GET_NAME for the
single live init task. It runs at the existing usercopy provider slot 075.
All other prctl operations continue through the retained route. The
[builder](../tools/build_disk_init_task_controls.py) checks the source,
compiler and layout digests and reproduces the retained object before
compiling its replacement. The other 101 objects stay pinned.

The [usercopy ABI](../compatibility/disk-init-usercopy-frame-abi.json)
ends its named regions at byte 119032 of the 122880-byte context. This
profile uses the aligned range [119040,119072) inside that same root.
Each fresh context begins with an all-zero record. The first successful
operation materializes the initial mask 0022 and task name init, applying
the requested update if any. The initialized record consists of these fields.

| Relative bytes | Contents |
| --- | --- |
| 0 through 7 | ASCII HKTASK01 |
| 8 through 15 | Little-endian permission mask from 0 through 0777 |
| 16 through 31 | NUL-terminated name padded with zeroes |

Malformed records produce EIO without changing the user page or record.
The route rejects stopped tasks before updating the saved register frame.
It borrows the saved request and the task record as disjoint ranges and
releases both loans before returning through the existing frame adapter.

The [Linux syscall handlers](../tests/linux_reference/getrusage_values_locked/kernel/sys.c)
and [x86-64 table](../tests/linux_reference/preadv_locked/arch/x86/entry/syscalls/syscall_64.tbl)
supply the operation and argument rules. umask exchanges the low nine bits
and returns the previous mask. PR_SET_NAME reads at most 15 bytes, stopping
at the first NUL. The entire admitted prefix is validated before any name
change. PR_GET_NAME requires room for all 16 bytes. Pointers retain all
64 bits. An inaccessible range produces EFAULT. Partial copy-out faults,
process connector events, shared filesystem contexts, fork inheritance
and applying the mask at file creation remain outside this profile.

## Verification

Use the pinned User-view compiler and a fresh output directory.

```sh
python3 -I -S -B tests/test_disk_init_task_controls.py \
  --compiler /absolute/path/to/user-views \
  --qemu /absolute/path/to/run-qemu --output build/task-controls
```

The [test](../tests/test_disk_init_task_controls.py) checked 4771 complete
raw frames, user pages, contexts and boundary canaries. It exchanged all
512 masks, checked every GET_NAME page offset and exercised truncated
input, corrupt records and independent task contexts. Another 18 invalid
root sizes and 12 stopped-task requests were rejected. A separate Linux
child matched 528 raw calls, changing only its own mask and name.

Both PC and Q35 booted a CPL3 workload with 19 returning syscalls and one
exit. The new state survived intervening open, getpid and close operations.
Both complete result pages and saved QMP replays matched. The default
runtime and whole-kernel acceptance remain unchanged.
