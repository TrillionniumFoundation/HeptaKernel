# Anonymous RAM files in disk-init

The optional [memfd provider](../src/disk_init_memfd.inc.hepta) extends
[regular file creation](disk-init-mknod.md) with x86-64 memfd_create
(319), F_GET_SEALS and a limited F_ADD_SEALS through fcntl (72).
The descriptor supports ordinary reads and writes, seeking, metadata,
duplication, advisory locking and close. It has read/write access,
O_LARGEFILE, mode 0777 independent of umask and zero links. Its debug
name never enters the namespace.

The provider validates the first 250 user bytes at most. A name of
0 through 249 bytes may include slashes. Missing user memory returns
EFAULT. A 250th nonzero byte returns EINVAL. This follows the
[Linux memfd implementation](https://github.com/torvalds/linux/blob/v6.18/mm/memfd.c).
MFD_CLOEXEC, MFD_ALLOW_SEALING and MFD_EXEC are accepted. Huge pages
and MFD_NOEXEC_SEAL return EOPNOTSUPP. An incompatible pair of
execution flags or an unknown bit returns EINVAL.

## Allocation and release

The profile uses a detached RAM inode from the two-file pool. A full
descriptor table returns EMFILE. If neither detached extent can be
reused, creation returns ENOSPC. A newly allocated file starts with an
empty, cleared 4096-byte extent and an advanced generation. The
[builder](../tools/build_disk_init_memfd.py) takes the original HIA
allocator, validators and publication functions from the pinned VFS
open provider. The namespace rows remain byte-identical on success.

The half-open context range [119592, 119608) contains two inode words.
Zero denotes an ordinary file. One denotes an anonymous file open for
sealing and two denotes F_SEAL_SEAL. Without MFD_ALLOW_SEALING, the
file begins with F_SEAL_SEAL. Duplicate descriptors see the same
state. Closing or replacing the last reference clears the word, also
when close_range releases multiple descriptions.

An unsealed file accepts a zero seal mask or F_SEAL_SEAL. Further
seals on a sealed file return EPERM. The provider rejects write, grow,
shrink, future-write and execution seals with EOPNOTSUPP on an
unsealed file. It has no procfs name reporting, separate shmem mount
or file-backed mmap. The profile retains the single-task context size and
optional 103-object link. The default boot is unchanged. Full Linux
acceptance remains on hold.

## Verification

~~~sh
python3 -I -S -B tests/test_disk_init_memfd.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/memfd
~~~

The [campaign](../tests/test_disk_init_memfd.py) checks every admitted
name length at the page boundary, both inode slots, allocation errors,
corrupt state, seals, neighboring words and unchanged file operations.
Its Linux child checks real anonymous files and descriptor aliases.
PC and Q35 exercise independent opens, successful sealing, I/O, alias
replacement, close_range, inode reuse and full saved-page replay.
