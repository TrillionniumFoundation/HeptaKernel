# Per-task keep-capabilities bit

The [keep_caps provider](../src/disk_init_keep_caps.inc.hepta)
adds PR_GET_KEEPCAPS, PR_SET_KEEPCAPS and PR_GET_SECUREBITS
to the existing prctl path. Setting the keep bit changes both
readbacks. The setter accepts the full unsigned argument only
when it is zero or one. A locked keep bit refuses a setter
with EPERM after that argument check.

Task byte 119468 holds the keep and lock bits. It follows
the four-byte [named semaphore key](disk-init-sem-key.md)
and precedes per-file modes at 119472. The represented task
has no other securebits. The implementation grants no new
capabilities and does not implement PR_SET_SECUREBITS,
credential transitions or exec-time bit clearing.
Full Linux acceptance remains unchanged.

See [Linux commoncap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/security/commoncap.c)
and [securebits.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/securebits.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_keep_caps.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/keep_caps
~~~

The [campaign](../tests/test_disk_init_keep_caps.py) checks
4,692 hosted frames and 43 Linux comparisons in a disposable
child. The PC and Q35 guests each verify 16 calls including
interleaved semaphore creation, lookup and removal, and replay
the saved guest image.
