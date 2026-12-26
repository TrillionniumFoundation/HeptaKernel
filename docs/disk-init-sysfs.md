# Filesystem type enumeration

The [sysfs provider](../src/disk_init_sysfs.inc.hepta) extends
[lockall](disk-init-lockall.md) with x86-64 syscall 139. This
historical system call enumerates filesystem types. The profile
exports one type, hkfs, for the [RAM namespace](disk-init-statfs.md)
with magic 0x484b4653. The read-only ext2 image used at boot does
not register a mounted user filesystem.

Option 1 looks up a NUL-terminated name within PATH_MAX. Option 2
copies the indexed name and its terminator into user memory.
Option 3 reports the number of types. Index zero is valid.
An unknown name or index returns EINVAL. The provider distinguishes
an inaccessible input from an unterminated full-page name, and can
expose a partial final output on EFAULT. Dynamic filesystem
registration and the separate sysfs virtual filesystem remain
outside this profile. Defaults and full Linux acceptance are
unchanged.

See Linux [fs/filesystems.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/filesystems.c)
and [mm/util.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/util.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_sysfs.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/sysfs
~~~

The [campaign](../tests/test_disk_init_sysfs.py) sweeps all input
and output offsets. The Linux child needs the sysfs system call
enabled. It checks 40 calls, mapping a sampled host type to the
guest type for each successful name round trip. It compares the
error cases directly. PC and Q35 each check 14 results, the full
page and saved replay.
