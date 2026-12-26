# File owners, signal numbers and write lifetime hints

The [fcntl owner profile](../src/disk_init_fcntl_owner.inc.hepta)
extends the [record lock profile](disk-init-posix-locks.md) with nine
regular-file fcntl commands. These operations follow the
[Linux fcntl implementation](https://github.com/torvalds/linux/blob/v6.18/fs/fcntl.c)
within the single-task namespace.

| Commands | Check and state |
| --- | --- |
| F_SETOWN, F_GETOWN | PID 1, process group −1 and zero to clear |
| F_SETOWN_EX, F_GETOWN_EX | TID, PID and process-group records with ID 0 or 1 |
| F_GETOWNER_UIDS | Two 32-bit outputs for the task's real and effective UID |
| F_SETSIG, F_GETSIG | Zero for the default choice or signal numbers 1 through 64 |
| F_SET_RW_HINT, F_GET_RW_HINT | Inode write lifetime values from 0 through 5 |

The eight open descriptions store owner and signal fields in
[122000, 122128). Descriptor aliases share both settings. Independent
opens have separate settings. The last close or replacement clears
both fields. Two 64-bit hint words in [122128, 122144) follow the
inodes, including after unlink. Each new allocation clears its hint.
The credential query uses separate four-byte stores and tests the
partial output at the edge of the guest page.

The profile stores and reports these settings. Asynchronous signal
delivery, device-specific use of lifetime hints and ownership outside
the guest's single task remain out of scope. The default image and
full Linux acceptance status are unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_fcntl_owner.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/fcntl-owner
~~~

The [campaign](../tests/test_disk_init_fcntl_owner.py) compares full
frames and task state and uses Linux duplicate descriptors and
independent opens. Its Linux check verifies the actual PID, process
group and credentials before mapping them to guest values. PC and Q35
exercise descriptor replacement, close, unlink, inode reuse, invalid
inputs and saved whole-page replay.
