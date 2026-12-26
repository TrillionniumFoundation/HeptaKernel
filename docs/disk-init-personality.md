# Personality and uname

The [personality provider](../src/disk_init_personality.inc.hepta)
extends [sysfs](disk-init-sysfs.md). It handles x86-64 personality
(135) and uname (63) for a single running task. A 32-bit value of
0xffffffff queries the previous personality. Setting the mode
returns the old value and stores the new one at task bytes
[122784,122792).

PER_LINUX32 changes the machine field from x86_64 to i686. UNAME26
projects 7.3.4-hepta as 2.6.63-hepta. Both can be combined, and
mode zero restores the default. The original 390-byte record is
built from the pinned [UTS code](../src/disk_init_uname.inc.hepta).
An out-of-page buffer returns EFAULT before any bytes are changed.
Unsupported modes return EOPNOTSUPP and preserve the previous mode.
The profile does not implement 32-bit syscall entry, exec inheritance,
new address layouts or other personality flags. The default build
and full Linux acceptance are unchanged.

The Linux references are
[kernel/exec_domain.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exec_domain.c)
and [kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_personality.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/personality
~~~

The [campaign](../tests/test_disk_init_personality.py) checks
all sixteen pairs of supported modes in an isolated x86-64 Linux
child with personality changes enabled. It checks release and
machine relative to the host's initial uname and compares all
other fields with that initial record. PC and Q35 each exercise
17 calls, verify the full page and repeat the saved observations.
