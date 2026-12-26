# Renaming files in the disk-init RAM namespace

The [file-rename provider](../src/disk_init_file_rename.inc.hepta)
extends [openat2](disk-init-openat2.md) on slot 075. The existing rename
(82), renameat (264) and renameat2 (316) path decoders now handle moves
of regular files to unused names and RENAME_EXCHANGE between two files
or between a file and an empty directory.

Names occupy 40 bytes after each eight-byte inode or directory mode field.
The [HIA directory relabel operation](../src/disk_init_directory_rename.inc.hepta)
already moves and exchanges that range. The extension computes the correct
row addresses in both tables after both names have passed lookup. It
validates the graph, executable pin and mode records before changing
names. The inode, mode, generation, size, data, descriptor offsets and
reference counts stay with each object. The old spelling becomes
available immediately after a move.

The Linux [rename implementation](https://github.com/torvalds/linux/blob/v6.18/fs/namei.c)
provides the comparison for supported operations. RENAME_NOREPLACE rejects
existing names. Ordinary same-file renames succeed without a change.
Moving a file onto a directory returns EISDIR and the inverse returns
ENOTDIR. Replacing another regular file requires handling an unlinked
inode and its open references. Both imported file rows are mandatory
for this VFS, so this case returns EOPNOTSUPP. Hard link creation,
whiteouts, persistent updates, arbitrary path walks and concurrent tree
changes remain outside this profile.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_file_rename.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/file-rename
```

The [campaign](../tests/test_disk_init_file_rename.py) compares the full
context, graph, directory entries, saved frame and user page for every
name length pair from 1 to 31. It also exercises the previous directory
matrix and checks malformed state before publication. A Linux child
records inode identities, modes, open-file data and final names in an
isolated directory. Each guest moves a file, reuses its name for a
directory, exchanges both kinds of objects, and verifies chmod and
truncate through previously opened descriptors. The default image and
whole-kernel qualification remain unchanged.
