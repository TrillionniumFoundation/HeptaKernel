# Mode changes on live disk-init directories

The [HIA extension](../src/disk_init_directory_chmod.inc.hepta) handles
chmod (90), fchmodat (268) and fchmodat2 (452) on the eight mutable
directory slots. The [builder](../tools/build_disk_init_directory_chmod.py)
reproduces the truncate provider and adds the directory-chmod profile
to the [slot 075 registry](../tools/disk_init_usercopy_profiles.py).

The [Linux chmod_common and do_fchmodat handlers](https://github.com/torvalds/linux/blob/master/fs/open.c)
guide the argument and flag handling. A matching directory retains its
type, inode, name and slot. Only the low twelve mode bits are replaced.
The task's umask applies at mkdir and has no effect on later mode changes.
The directory validator admits set-user-ID and set-group-ID bits on
existing directories. The mkdir route keeps its previous creation rules.

fchmodat2 accepts AT_SYMLINK_NOFOLLOW and AT_EMPTY_PATH. Other flags
return EINVAL before reading the pathname. A root-relative name uses
AT_FDCWD. An absolute name ignores the supplied descriptor. A relative
name under a regular file returns ENOTDIR. A closed descriptor returns
EBADF. The fixed root, regular-file mode changes, empty-path mutation,
directory descriptors, symlinks, ACLs and timestamp updates are outside
this profile. There is one live owner task and no nested path traversal.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_directory_chmod.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/directory-chmod
```

The [test](../tests/test_disk_init_directory_chmod.py) cycles through
all 4096 combinations, reading each new mode via stat or statx and
checking all root bytes and canaries. The Linux child sets its own umask
to 0777 and compares the three interfaces against a temporary directory.
It verifies that the inode remains stable and that the resulting mode
matches every request. Four extra Linux cases check flag, pathname and
fault ordering.

All 8232 direct native checks and 4100 raw Linux comparisons passed. The
PC and Q35 workloads each returned from 22 CPL3 syscalls before exit. They
checked mode changes across rename and exchange, a removed directory's
replacement and the unchanged creation mask. Both complete pages and
saved QMP replays matched. The default image and whole-kernel qualification
are unchanged.
