# Legacy old-stat / native i386 new-stat copied-value projections

Three ordinary native HIA value transforms from original Linux
`fs/stat.c cp_old_stat` and `cp_new_stat` at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Existing native LP64 fstat/newstat,
compat_stat, stat64 and statx scopes are not replaced. Original old-stat
warning state/current->comm/logging precedes the selected value block and
is deliberately outside it. No actual task, warning, path/file/device,
identity, namespace, config, permission, usercopy, or default dispatch is
read or implemented.

| Export | Input bytes | Output bytes |
|---|---:|---:|
| native_linux_legacy_stat_old_lp64_values_v1 | 216 (192 kstat +24 explicit supplied values) | 32 |
| native_linux_legacy_stat_old_ilp32_values_v1 | 196 (172 kstat +24 supplied values) | 32 |
| native_linux_legacy_stat_new_ilp32_values_v1 | 196 (172 kstat +24 supplied values) | 64 |

The 24-byte suffix is already-mapped UID/GID u32, supplied overflow UID/GID
u32 fallback bit patterns, and full u64 UID16 profile (0 or 1). These are
external copied numeric inputs; no real config/namespace/identity is
queried. Both CONFIG_UID16 off/on original C profiles are compiled and
checked. The source-pinned x86 selectable configuration does not mean
any live kernel is configured that way. Original fallback rule and
16-bit assignments match the separate compat_stat value family.

The selected original semantics are deliberately **not** collapsed into
the compat_stat rules:

- Old-stat uses old_encode_dev = (MAJOR<<8)|MINOR cast to u16 without an
  old_valid_dev check. Large supplied device numbers still encode/truncate.
  Inode and nlink must fit 16 bits. Native i386 old-stat checks signed
  stat->size > MAX_NON_LFS **after ino/nlink**. Negative sizes pass
  this original signed comparison and narrow to u32. LP64 old-stat has
  no size guard, even though its old wire size is u32.
- Native i386 new-stat checks original signed size > MAX_NON_LFS first,
  then ino fits u32 and nlink fits u16; negative sizes again pass the
  signed bound. This differs from the already verified compat_stat
  unsigned-size check. Native i386 new-stat uses new_encode_dev, with
  four-byte device fields so original smaller-device validity checks
  are false. All other specified timestamps/counters narrow as original.
- Padding in old-stat (bytes 14–15) is zero by original memset; native
  i386 new-stat's two unused words are exactly zero by its original
  INIT_STRUCT_STAT_PADDING. No additional normalization.
- Content refusals (unsigned -75/EOVERFLOW) and pure shape/profile refusals
  (unsigned -22) write no output. This is successful copied-value scope,
  not actual user-copy fault, warning or live filesystem behavior.

## Actual qualification

C oracle preserves the original old-stat block from memset onward,
excluding only its preceding warning/task/log path, and the original
new-stat function. Actual C old/new struct definitions, field widths and
offsets asserted, original encoding helpers and highuid macros extracted
from pinned source; identity mapping replaced only with caller-supplied
numeric values and real copy replaced with local byte observation.
LP64 GCC -O0/-O2 original old-stat in both UID16 configurations; genuine
native i386 old/new GCC -m32 -O0/-O2 original ELF32 in both UID16
configurations executes under SHA-pinned, signed-package QEMU i386 user
mode. Direct host ELF32 launch returns errno8; no physical IA32 claim.
Changing an expected byte makes actual original ELF32 witness exit2.

Both actual HIA native cold builds match 7,014 case groups (1,169 LP64
per UID16 profile per optimization, 2,338 ILP32 per UID16 profile per
optimization), including 1,576 EOVERFLOW refusals, 78 no-write shape/
profile guards, five actual compilable mutants detecting wrong signed-size
negative rule, old inode width, old/new device encoding and UID16
selection. Independent byte model and original C agree. Two separate
cold directories reproduce every receipt byte. One exact previously
published HIA compat_stat helper source is reused at author time.

```sh
python3 tools/author_linux_legacy_stat_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/legacy-stat-values.hepta
cmp src/linux_legacy_stat_values_v1.hepta /tmp/legacy-stat-values.hepta
python3 tests/test_linux_legacy_stat_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --build /tmp/legacy-stat-qualification
```

Actual receipt: `compatibility/linux-legacy-stat-values-v1-local-receipt.json`.
