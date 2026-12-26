# Publishing anonymous temporary files

The [linkat extension](../src/disk_init_linkat.inc.hepta) supports x86-64
linkat (265) with an empty source string and AT_EMPTY_PATH. The source
descriptor must refer to a linkable [O_TMPFILE](disk-init-tmpfile.md)
inode. Any duplicate of its original open file description can publish
the first name. AT_SYMLINK_FOLLOW is accepted in this flat namespace.
The current owner also opened the descriptor, as required for this
[Linux operation](https://github.com/torvalds/linux/blob/v6.18/fs/namei.c).

A successful publication replaces the detached row with the destination
name. The existing inode retains its contents, generation, mode and all
open file descriptions. stat and fstat then report one link. An
independent open sees the same data and has its own offset and flags.
The original aliases still report O_TMPFILE through F_GETFL.

## Lifetime

The profile reuses the existing per-inode anonymous-state word.
An unnamed exclusive file records O_TMPFILE with O_EXCL. A published
file records O_TMPFILE with its original open description number
from 1 through 8. When the original description is retired, the
provider clears that marker even if independent descriptions still
hold the inode. Reusing the description slot cannot transfer the
O_TMPFILE flag to a different open.

Existing destinations return EEXIST. O_EXCL prevents publication,
and unlinking a published name cannot make it linkable again.
Anonymous memory files return EXDEV. The two-row filesystem supports
one name per regular inode. Additional hard links, nonempty source
paths, cross-directory traversal and cross-task credential checks
remain outside this profile. No default build or qualification changes.

## Verification

~~~sh
python3 -I -S -B tests/test_disk_init_linkat.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/linkat
~~~

The [campaign](../tests/test_disk_init_linkat.py) requires an x86-64
Linux temporary filesystem supporting O_TMPFILE and AT_EMPTY_PATH
publication by the opening task. It checks all supported name lengths,
both inode slots, aliases, malformed state and failure atomicity.
The Linux child compares real temporary files and verifies published
inode numbers and data. PC and Q35 additionally check descriptor
reuse, unlink, metadata and saved-page replay. The cumulative file
regression helper selects this behavior only at the linkat stage.
