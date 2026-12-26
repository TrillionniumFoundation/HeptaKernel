# Child accounting and resource comparisons

The [accounting provider](../src/disk_init_accounting_ops.inc.hepta)
extends [itimer](disk-init-itimer.md). The single task has no children
and has never collected child resources. wait4 (61) checks options
before the PID selector, returns ESRCH for INT_MIN, and returns
ECHILD for a valid request. No status or usage pointers are touched.
getrusage (98) emits the 144-byte zero record for RUSAGE_CHILDREN,
including a partial write on a page-end fault. Self and thread CPU
accounting are unavailable and return EOPNOTSUPP. Invalid selectors
return EINVAL. Fork, reaping a live child, the default boot route
and full Linux acceptance are outside this profile.

The [builder](../tools/build_disk_init_accounting_ops.py) moves
the existing kcmp helpers to object 105. It preserves the usercopy,
file and metadata units and all 121 process definitions outside the
two routing functions. Four shared definitions are reachable from
both units. Object 104 imports accounting_route at two sites and
accounting_dispatch at one. Object 105 imports file_fd at one site.
The standalone link contains 106 objects. The accounting text is
9,556 bytes at [0x3d42e0,0x3d6834) and its ABI record occupies
992 bytes. Other layouts must resolve and verify their own addresses.

The Linux references are
[kernel/exit.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c)
and [kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_accounting_ops.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/accounting_ops
~~~

The [campaign](../tests/test_disk_init_accounting_ops.py) rebuilds
the expected ABI records and linked text, rejects mutations, sweeps
all three routing levels, and compares 461 Linux calls in a fresh
child with no child processes of its own. PC and Q35 each check
16 results, full-page output and replay.
