# Regular file modes in the disk-init namespace

The [file-modes provider](../src/disk_init_file_modes.inc.hepta) extends
[owner permission checks](disk-init-access.md) at slot 075. It implements
regular-file chmod (90), fchmod (91), fchmodat (268) and fchmodat2 (452)
for the two imported RAM inodes. An empty string plus AT_EMPTY_PATH on
fchmodat2 resolves the live descriptor. Existing directory changes still
use the directory table. The builder and registration leave every earlier
profile selectable with its original object digest.

## State and visibility

Two 64-bit words at context offsets 119472 and 119480 belong to inodes 1
and 2. Zero selects the original 0600 mode. Each initialized value stores
S_IFREG and the requested 01777 bits, so 0000 is distinguishable from an
unused record. Lookup uses the namespace's inode ID or the inode referenced
by the open file description. Swapping the name-to-inode mapping preserves
the modes. The implementation validates descriptor state, executable pins
and the previous mode before publishing one word. Neither the data version
nor the descriptor offset changes on chmod.

The Linux [chmod and access handlers](https://github.com/torvalds/linux/blob/master/fs/open.c)
and [open checks](https://github.com/torvalds/linux/blob/master/fs/namei.c)
guide these decisions. New open and openat requests check owner read and
write permissions for the requested access mode. O_TRUNC and pathname
truncate require write permission. Existing descriptors retain their
previously granted I/O rights. Access checks, stat, lstat, fstat, newfstatat
and statx observe the current mode. Both the direct page and the existing
staged usercopy paths for open and legacy stat consult the same records.

The profile has a single owner without DAC overrides. Changes ignore
umask. Regular-file setuid and setgid requests return EOPNOTSUPP because
credential transitions and clearing those bits on write are outside the
profile. ACLs, multiple principals, persistent metadata, real clocks,
changes to the root and arbitrary multi-component paths remain outside
scope. The namespace and changes last for the current guest run.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_file_modes.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/file-modes
```

The [campaign](../tests/test_disk_init_file_modes.py) checks both inodes
through every supported mode and covers duplicate descriptors, swapped
namespace entries, invalid graph data, canaries, output overlap and
denied opens. It also runs the earlier tests through truncate.
The Linux child compares all 1024 modes through five call forms on
a temporary owned file and records whether the host has a DAC override.

The main PC and Q35 programs exercise direct and staged opens, a staged
fstat and pathname stat, denied truncate, reads and writes on an existing
descriptor after chmod 0000, and visibility through aliases. A second
program reuses the directory-only test with one expected change. The
regular-file chmod succeeds. Each guest check includes the full user
page, saved replay, return count and task exit. Whole-kernel acceptance
remains on hold and the default image is unchanged.
