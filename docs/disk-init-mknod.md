# Regular mknod and mknodat in disk-init

The optional [HIA extension](../src/disk_init_mknod.inc.hepta) adds
x86-64 mknod (133) and mknodat (259) to the [split file
providers](disk-init-file-ops-split.md). Both accept a zero type or
S_IFREG. The device argument is ignored for regular files, following
[Linux do_mknodat](https://github.com/torvalds/linux/blob/v6.18/fs/namei.c).
An existing name returns EEXIST. Directory creation through this
interface returns EPERM, and invalid file types return EINVAL.

The provider reuses the exclusive pathname check, task umask, graph
validation and inode selection from [file creation](disk-init-file-create.md).
After selecting a detached inode it stages one candidate namespace row,
clears the 4096-byte extent, advances its generation, sets the mode and
publishes the name. It takes no descriptor and leaves all open
descriptions unchanged. A full descriptor table therefore still permits
creation. Open descriptions or an executable pin on a detached inode
prevent its reuse.

Only regular files in the current flat RAM namespace are supported.
Device nodes, FIFOs, sockets, setuid and setgid creation return
EOPNOTSUPP. The split object interface, context layout and default boot
stay unchanged. Whole-kernel qualification remains on hold.

## Verification

~~~sh
python3 -I -S -B tests/test_disk_init_mknod.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mknod
~~~

The [test](../tests/test_disk_init_mknod.py) compares complete guarded
frames, the user page and context for all 512 umasks, both inode slots,
permuted namespace rows and failure cases. A Linux child also checks
regular files with its soft descriptor limit temporarily set to zero.
The PC and Q35 guests fill the descriptor table, create a file, verify
its metadata and contents, unlink it while open and reuse it after the
last close. Every return value and the final page are checked on replay.
