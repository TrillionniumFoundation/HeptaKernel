# Pathname truncate in the RAM graph

The [HIA extension](../src/disk_init_truncate.inc.hepta) adds truncate (76)
to the [User-view registry](../tools/disk_init_usercopy_profiles.py). The
[builder](../tools/build_disk_init_truncate.py) verifies the cumulative
fallocate profile before compiling its replacement for slot 075. The
compatibility bridge at 026 remains available for statx by path or by
descriptor. All other provider objects retain their original positions.

The implementation follows the [Linux pathname truncate handlers](https://github.com/torvalds/linux/blob/master/fs/open.c)
for length validation, lookup and regular-file admission. The requested
length is a signed 64-bit value. A negative length returns EINVAL before
touching the pathname. The same root namespace serves mkdir, stat and
truncate. Lookup reads the inode number stored in the matching row, so
reordering the two imported names preserves their identities.

A missing name returns ENOENT. A live directory or the root slash returns
EISDIR. File mutation requires a sound descriptor graph and a consistent
executable pin. A pinned target returns ETXTBSY, even if its size already
matches. A request above 4096 bytes returns EFBIG. Resizing through a
pathname works with no open descriptor, or with only read-only descriptors
for the target. The single init task owns both imported files.

Changes clear the entire interval between the old and new sizes. Shrinking
therefore discards the old suffix and subsequent extension cannot expose
stale data. The implementation updates the size and advances the inode
generation once. Equal sizes leave the graph unchanged. The graph owner's
offsets, descriptor flags, reference counts and pin are preserved. The
fixed page, single-component name limit and single-task assumptions from
the [directory profile](disk-init-directories.md) still apply. Persistent
storage, leases, ACLs and timestamps remain outside this profile.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_truncate.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/path-truncate
```

The [test](../tests/test_disk_init_truncate.py) verified 4339 full native
frames, including all 4097 admitted sizes, swapped namespace rows,
malformed graphs, pinned targets, generation exhaustion and error ordering.
The Linux child checked 222 raw calls with two temporary files and a
directory. Comparisons included file length, data and the seek position of
an independent read-only descriptor.

PC and Q35 each executed 23 returning CPL3 calls and one exit. The
workload shrank an open file, regrew it, confirmed zeroed data and checked
the shared cursor and statx results. A second file was truncated with no
open descriptor. Both complete pages and saved QMP replays matched. The
default image and whole-kernel qualification remain unchanged.
