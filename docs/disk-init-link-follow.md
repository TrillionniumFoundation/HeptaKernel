# Following links to regular RAM files

The optional link_follow profile resolves a final symbolic link for
open, openat, stat, newfstatat, statx, access, faccessat and faccessat2.
lstat and AT_SYMLINK_NOFOLLOW queries keep the link's own inode, mode
and length. faccessat2 can check the link itself with the same flag.
O_NOFOLLOW rejects an ordinary open of a link with ELOOP. Combining
O_CREAT and O_EXCL rejects an existing link with EEXIST.

The [HIA resolver](../src/disk_init_link_follow.inc.hepta) reads the
link from the live inode store. It checks the target length and resolves
a single filename with an optional leading slash. Missing targets
return ENOENT. There are only two file slots. Encountering another
symbolic link after both have been visited establishes a cycle and
returns ELOOP.

In this single-task runtime, the frame dispatcher can temporarily
exchange the two name-to-inode associations while calling the regular
file operation. It restores both before publishing an event or returning
to the caller, including permission failures and stopped frames. An
open descriptor retains the resolved inode. The application pathname
remains intact. A concurrent namespace would require synchronization or
an independent per-lookup view.

The profile supports the existing regular open flags and the root
namespace. It does not implement O_PATH, creation through dangling
links, arbitrary directory traversal or general Linux path walking.
Directory targets and nested components return EOPNOTSUPP.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_link_follow.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/link-follow
python3 -I -S -B tests/check_disk_init_directory_stack.py build/link-follow/guest.elf
~~~

The [tests](../tests/test_disk_init_link_follow.py) compare descriptor
identity, file and link metadata, permissions, dangling links and cycles
with Linux. The host checks include every context byte, the register
frame, page and guards, both possible link slots, stopped frames and
invalid stored lengths. PC and Q35 open a target through a link, remove
the target, query metadata on the remaining link and construct a cycle.
