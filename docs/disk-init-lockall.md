# Whole-image memory locking

The [lockall provider](../src/disk_init_lockall.inc.hepta) extends
[memlock_limit](disk-init-memlock-limit.md) with munlockall (152)
and the argument and budget checks for mlockall (151). Releasing
all locks clears the private data page lock, including on-fault
mode, even after the task has lowered its memory lock limit. The
next MS_INVALIDATE request observes that release.

The execution image contains at least one text page and one data
page. Its maximum permitted lock budget is only one page.
Consequently MCL_CURRENT requests cannot succeed. They return
ENOMEM with a positive budget and EPERM with no budget. Invalid
flag combinations fail with EINVAL first. An otherwise permissible
future-only request returns EOPNOTSUPP because the mapping owner
does not yet propagate locks to future mappings. The profile makes
no claim of successful whole-image locking. Default images and
full Linux acceptance are unchanged.

See the [Linux implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mlock.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_lockall.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/lockall
~~~

The [campaign](../tests/test_disk_init_lockall.py) checks the
complete task state, argument precedence and repeated release.
An unprivileged Linux child compares 118 calls under four budgets.
PC and Q35 each check 20 results, a complete page and saved replay.
