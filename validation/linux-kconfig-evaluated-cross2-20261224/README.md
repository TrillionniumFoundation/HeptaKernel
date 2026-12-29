# Further genuine PowerPC/s390/MIPS/LoongArch Kconfig profiles

Final gate revision evaluated 12 actual initial/cold Kbuild configurations
from the exact Linux source pin with 8,654 materialized tracked leaves. All
initial and fresh cold `.config`, `auto.conf` and `auto.conf.cmd` raw bytes
match per profile. Original upstream `testconfig` collected and passed 21/21
per architecture. Real default and per-config compile/link ELF identities
are retained; the toolchains are not host substitutes.

| ARCH | Original profile | Active assignments | Modules | Parsed includes | Actual target |
|---|---|---:|---:|---:|---|
| powerpc | defconfig | 1,988 | 381 | 1,725 | 64-bit LE, ELF21 |
| powerpc | allnoconfig | 385 | 0 | 1,725 | 32-bit BE, ELF20 |
| powerpc | allmodconfig | 14,751 | 10,032 | 1,725 | 64-bit BE, ELF21 |
| s390 | defconfig | 2,062 | 639 | 1,696 | 64-bit BE, ELF22 |
| s390 | allnoconfig | 455 | 0 | 1,696 | 64-bit BE, ELF22 |
| s390 | allmodconfig | 13,181 | 9,082 | 1,696 | 64-bit BE, ELF22 |
| mips | defconfig | 1,163 | 3 | 1,721 | 32-bit LE, ELF8 |
| mips | allnoconfig | 393 | 0 | 1,721 | 32-bit BE, ELF8 |
| mips | allmodconfig | 14,143 | 9,811 | 1,721 | 32-bit BE, ELF8 |
| loongarch | defconfig | 2,839 | 913 | 1,703 | 64-bit LE, ELF258 |
| loongarch | allnoconfig | 445 | 0 | 1,703 | 64-bit LE, ELF258 |
| loongarch | allmodconfig | 14,688 | 10,094 | 1,703 | 64-bit LE, ELF258 |

The PowerPC original generated target trace has two original merge inputs
(base+little-endian fragment); the MIPS original generated target trace has
12 (base, ISA, endian and nine board fragments). Every observed source input
was validated against its pinned Git blob. Earlier gate admission refused the
nonexistent presumed physical default target path for these architectures;
the original Linux Makefiles instead define generated targets. The subsequent
original generated configs succeeded but a quiet-vs-verbose marker expectation
in the gate refused their logs; these earlier actual generated `.config`
bytes match the final results exactly. Both prior gate refusals are retained
and not misrepresented as Linux failures. Three real missing/modified fragment
controls refused; three new generated target tests and the earlier sixteen
cross/x86/inventory unit tests all passed. Both earlier genuine s390 and
LoongArch 3-profile runs match the final raw/map/dependency identities.

The 196-member evidence archive is split into two exact parts; it contains
all actual config/auto.conf/log/dependency/source rows and original ELF probe
objects. The public `.cmd` derivative normalizes only the single absolute
srctree guard, as in previous checkpoints. Earlier raw-log hashes and
normalized logs are preserved; the actual observed merge rows independently
bind original source path/blob identities. The original prior cross gate
source hashes are preserved in the historical commits/reports and the new
source revision is explicitly bound in this checkpoint.

```sh
python3 validation/linux-kconfig-evaluated-cross2-20261224/replay.py
```

This records four additional physical directories and twelve tested Kbuild
configurations, not all configurations, all architecture directories, Linux
functional compatibility, or native HIA implementation. Both completeness
flags remain false. Rejoining the earlier qualified profiles is captured in
`linux-kconfig-evaluated-inventory-r2-20261224`.
