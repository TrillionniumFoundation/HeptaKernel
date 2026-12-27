# Process directory links

The [proc_links profile](../src/disk_init_proc_links.inc.hepta) implements
readlink and readlinkat for the current working directory and open file
descriptors. The supported absolute process paths are /proc/self/cwd
and /proc/self/fd/N, where N is one decimal digit. The bounded descriptor
table has eight slots. An absolute path ignores the supplied directory
descriptor. Closed descriptors have no process link.

The handler returns a slash for the working directory and open root
descriptors. It resolves a uniquely named regular inode on every call,
so a rename changes the observed link through every duplicate. It
copies at most the requested number of bytes without a trailing NUL.
The requested count is a signed 32-bit value. Nonpositive counts
return EINVAL. The output must fit the single writable page.

The root model cannot recover the exact opening name after unlink or
when more than one directory row points at an inode. Such links and
anonymous descriptor classes return EOPNOTSUPP. Ordinary existing
non-link paths return EINVAL. The implementation provides neither
general procfs traversal nor creation of symbolic links. Full Linux
acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_proc_links.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/proc-links
python3 -I -S -B tests/check_disk_init_directory_stack.py build/proc-links/guest.elf
~~~

The [tests](../tests/test_disk_init_proc_links.py) compare raw Linux
readlink and readlinkat calls for actual working directory, descriptor
and renamed-file links. The Linux child substitutes its real descriptor
numbers. For files it adds its private directory prefix to both the
expected target and buffer capacity, preserving the guest truncation
point. PC and Q35 check real opens, duplication, rename, unlink, stale
handles and exact output bytes. The hosted cases also cover overlapping
input and output, invalid buffers and corrupt directory records.
