# CSKY: pinned original Kbuild evaluated with genuine CK807 ABI v2 compiler

Three original Linux defconfig/allnoconfig/allmodconfig profiles, actual
syncconfig and cold olddefconfig/syncconfig: all raw config, auto.conf and
dependency command bytes agree. Original upstream testconfig collected and
passed exactly 21 cases. Resolved CPU CK807 ABI v2 little endian, genuine
target ELF252. Allmodconfig additionally enables FPU; the original Makefile
assembler CPU suffix `ck807f` was bound to actual compiler -Wa option,
rather than probing only default CK807.

Kernel.org nolibc GCC14.2.0/binutils2.42 archive SHA256 verified against
its independently TLS-acquired published signed checksum manifest and
actual kernel.org WKD autosigner signature (fingerprint
B8868C80BA62A1FFFAF5FDA9632D3A06589DA6B1). This attests master-mirror
contents; not a separate individual developer signature claim.
Original Linux cc-version and ld-version gates both pass. Earlier vendor
GCC6.3/ld2.27 actually refused those original minimums. A reproducible
source-build attempt is retained as a failed alternative, not a successful
compiler qualification. Shared inode exhaustion during a stricter retry was
retained before independent fresh successful replay.

Recheck: `python3 validation/linux-kconfig-evaluated-csky-20261224/replay.py`.

No CK610, untested CPU, full kernel build, runtime or HIA implementation claim.
