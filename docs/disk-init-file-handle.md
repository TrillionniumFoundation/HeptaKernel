# Identity-only file handles

The [file handle provider](../src/disk_init_file_handle.inc.hepta)
extends [listns](disk-init-listns.md) with x86-64
name_to_handle_at (303). It uses the regular-file lookup shared
with [file attributes](disk-init-file-attr-path.md). AT_HANDLE_FID
requests can identify an existing RAM inode by name or through
AT_EMPTY_PATH on an open descriptor. Renames and hard links
preserve identity. An open descriptor still identifies a file
after its last name is gone.

The provider writes a four-byte mount ID or an eight-byte unique
mount ID before the file handle. It reports the required eight
payload bytes and FILEID_INVALID on short buffers. A full payload
is a 32-bit inode and a zero generation. The identity is valid
only over the inode lifetime. A later inode can reuse it. The
guest does not support decoding or connectable handles, directory
handles, or partial writes within a faulting record.

See Linux [fs/fhandle.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/fhandle.c)
and [include/linux/exportfs.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/exportfs.h).
The default build and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_file_handle.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/file_handle
~~~

The [campaign](../tests/test_disk_init_file_handle.py) checks
11,031 frames and 534 Linux comparisons. The Linux child requires
a temporary filesystem with FILEID_INO32_GEN and statmount by
descriptor. It checks inode numbers against fstat, mount IDs
against statmount and generation consistency across lookups.
PC and Q35 each verify 21 calls, full-page output and saved replay.
