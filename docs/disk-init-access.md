# Access checks in the disk-init namespace

The [HIA provider](../src/disk_init_access.inc.hepta) handles access (21),
faccessat (269) and faccessat2 (439) in the single-owner RAM namespace.
The [builder](../tools/build_disk_init_access.py) extends the
[directory mode profile](disk-init-directory-chmod.md) at slot 075.

The Linux [do_faccessat handler](https://github.com/torvalds/linux/blob/master/fs/open.c)
defines the mode and flag checks. Modes are F_OK or combinations of R_OK,
W_OK and X_OK. The low 32 bits of modes, descriptors and flags are decoded
while pathnames retain their full pointer width. Invalid modes or flags
return EINVAL before pathname admission.

The profile models one owner with equal real and effective IDs and no
capability overrides. All requested permission bits must be present.
The two regular files have mode 0600. Live directories use their current
owner bits, including after chmod, rename and exchange. The working
directory permits all three operations for its owner. No operation changes
the namespace, graph, descriptor offsets or user page.

faccessat2 admits AT_EACCESS, AT_SYMLINK_NOFOLLOW and AT_EMPTY_PATH.
An empty string with AT_EMPTY_PATH resolves the working directory or an
open regular-file descriptor. Access checks use the file's permissions
independently of the descriptor's open mode. A null pointer remains a
fault. Relative paths under open regular files return ENOTDIR. Absolute
paths ignore the directory descriptor. The profile retains the existing
single-component and fixed-page bounds. ACLs, multiple users, privilege
overrides, mount policies and symlink traversal remain outside its scope.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_access.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/access
```

The [test](../tests/test_disk_init_access.py) exercised all pairs of owner
permissions and requested permissions, separately varying group, other
and special mode bits. The Linux child used an owned directory and a
write-only descriptor. It reports whether the host bypasses ordinary
directory permission denials and excludes those host-specific comparisons
when an override is active.

All 5088 direct frames and 398 Linux comparisons matched with no host DAC
override. PC and Q35 each completed 26 returning CPL3 syscalls and one
exit. Their full pages and saved replays matched after creation, permission
changes, rename, descriptor close and removal. The default image and
whole-kernel qualification remain unchanged.
