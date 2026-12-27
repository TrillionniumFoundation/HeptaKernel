# Fanotify process links

The optional fanotify_links profile supplies the Linux name
`anon_inode:[fanotify]` for a group reached through `/proc/self/fd/N`.
The [HIA extension](../src/disk_init_fanotify_links.inc.hepta) shares the
group marker predicate with the notification provider. Empty and ready
groups have the same name. A duplicated descriptor keeps that name after
the original descriptor closes.

The group uses token 9 so that tokens 7 and 8 continue to identify the
two symbolic link slots. The test checks both kinds of link.

The existing process-link limits still apply. Only the current task and
its RAM descriptors are visible. The selected profile does not mount
procfs or enumerate other tasks.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_fanotify_links.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/fanotify-links
python3 -I -S -B tests/check_disk_init_directory_stack.py build/fanotify-links/guest.elf
~~~

The [test](../tests/test_disk_init_fanotify_links.py) compares readlink
and readlinkat against native Linux before, during and after a queued
event on a private temporary file. It covers both storage slots, exact
byte truncation and page boundaries. The guest checks closed and duplicated
descriptors while an event remains pending.

The cumulative file lifetime test now applies the existing root access
expectation to dot paths after unlink. Earlier profiles keep the original
unsupported-path expectation.
