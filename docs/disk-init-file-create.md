# File creation and storage reuse in disk-init

The [file-create provider](../src/disk_init_file_create.inc.hepta) adds
creat (85) and creation through open (2), openat (257) and openat2 (437)
in the two-inode RAM namespace. It extends
[unlink and open file lifetime](disk-init-file-lifetime.md) and retains
the existing single-component and user-page constraints.

The provider checks the current task's umask on new files. A new
descriptor receives the requested access even when every permission
bit is masked. Future opens check the stored mode. Existing files keep
their modes when O_CREAT is used without O_EXCL. The creat call requests
O_CREAT, O_WRONLY and O_TRUNC. Unsupported setuid and setgid modes for new
files return EOPNOTSUPP.

A detached inode remains occupied until its last open description and
executable pin are gone. The search examines both slots and all eight
open descriptions. A full namespace returns ENOSPC, even if a name was
removed but a descriptor still holds its file. Generation exhaustion
returns EOVERFLOW. The candidate name goes into the native open packet
first. If descriptor allocation fails, the live namespace, graph and
old storage stay intact. After a successful allocation the provider
clears the full 4096-byte extent, sets the length to zero, advances the
data generation, installs the effective mode, then publishes the row.
The single-task runtime serializes the operation.

The provider does not grow the two-inode graph or persist changes to
disk. Arbitrary paths, hard links, ACLs, multiple users and concurrent
namespace mutation remain outside this profile. The default image and
whole-kernel qualification remain unchanged.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_file_create.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/file-create
```

The [campaign](../tests/test_disk_init_file_create.py) checks all 512
umasks through all four calls against Linux, all 1024 supported modes
on native frames, both inode positions, exhausted tables, frame
canaries and corrupted records. The PC and Q35 programs retain an alias
across unlink, release it, recreate the file and check data, zero length,
mode, status flags and old descriptor access. The earlier openat2 program
has one new expected result under this profile. Its create request on a
full namespace returns ENOSPC.
