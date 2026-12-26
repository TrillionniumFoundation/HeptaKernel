# Write seals on anonymous files

The [write seal profile](../src/disk_init_memfd_write.inc.hepta) builds
on [shrink seals](disk-init-memfd-shrink.md). F_ADD_SEALS accepts
F_SEAL_WRITE and F_SEAL_FUTURE_WRITE together with the existing shrink
and seal bits. F_GET_SEALS returns the combined mask through any alias.
The two write seals have the same effect on file writes in this model,
which has no writable shared memfd mappings.

A read-only HIA guard runs before file mutation. It recognizes scalar
and vector writes, positional writes, sendfile, copy_file_range and
fallocate. Nonempty writes and hole punching fail with EPERM under a
write seal. Linux shmem rejects zero-range allocation with EOPNOTSUPP.
Descriptor truncation remains controlled separately by F_SEAL_SHRINK.
The guard checks source availability for transfers and leaves cursor
and explicit offset updates to the original transfer provider.

Vector counts use their low 32 bits. A zero total in the resident
4 KiB table passes through. Nonempty vector tables outside that page
are conservatively rejected on write-sealed files. The profile does
not claim Linux error precedence for inaccessible multi-page vectors
or combinations of malformed inputs. Growth and execution seals remain
outside this profile. The default image and full Linux acceptance
remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_memfd_write.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/memfd-write
~~~

The [campaign](../tests/test_disk_init_memfd_write.py) checks both inode
slots, alias lifetime, tagged vector counts and zero-length requests.
Linux comparisons use two memfds, guard the transfer offsets and
confirm that refusal preserves both file contents and cursors. The
PC and Q35 guests exercise all writer families, truncation and reuse.
The metadata ABI check includes the new three-buffer guard and the
additional descriptor lookup in the ordinary file provider.

The corresponding Linux checks are in [shmem](https://github.com/torvalds/linux/blob/v6.18/mm/shmem.c).
