# Memory deny-write-execute policy

The [MDWE provider](../src/disk_init_mdwe.inc.hepta) extends
[private resources](disk-init-private-resources.md) with
PR_SET_MDWE (65) and PR_GET_MDWE (66). The task stores the
policy in byte 122749. REFUSE_EXEC_GAIN may be enabled alone
or with NO_INHERIT. Once enabled, changing either bit returns
EPERM. Setting the same mode again succeeds.

The provider checks the existing transfer page protection
requests. With MDWE enabled, a request to add execution permission
returns EACCES for mprotect and pkey_mprotect. Invalid flags,
bad keys and zero-length operations retain their original
handling. This policy check precedes the seal denial on that
page. The guest does not map new pages or create children, so
there is no mmap or inheritance path in this profile.

See Linux [kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
and [mm/mprotect.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mprotect.c).
The default build and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_mdwe.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mdwe
~~~

The [campaign](../tests/test_disk_init_mdwe.py) checks 7,392
frames and 380 Linux comparisons. Two child processes separately
enable the irreversible modes and verify the protection checks
on their own anonymous data page before and after sealing.
PC and Q35 each verify 19 calls, full-page output and saved replay.
