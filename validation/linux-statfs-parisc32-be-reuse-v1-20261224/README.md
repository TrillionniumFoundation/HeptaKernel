# PA-RISC32 signed public statfs copied-value reuse
Actual PA-RISC 1.1 big-endian ILP32 target selects signed public statfs-word,
unlike the prior unsigned SPARC32 exported header. Actual real target
compilation used the original exported headers and pinned Linux kstatfs,
layout 88-byte kstatfs / 64-byte statfs / 88-byte statfs64, original offsets
and signed field assertion. The original do_statfs_native/do_statfs64
bodies executed only on anonymous supplied local copied records.

Two final complete independent stable-basename target runs reused the
two exact existing 160 joint providers (zero additional HIA exports).
Each reproduced the original SPARC32 1,346-case exact transcript, 289
overflow/no-write outcomes per provider and 24 guards. Real freestanding
HPPA ELF32 big-endian original C under exact QEMU-user O0/O2 exit0, changed
expected input exit2. Only ordinary process termination wrapper. All final
cold C/object/ELF bytes, gzip artifacts and receipts identical.

Earlier attempts are not hidden: two actual C-value passes had full ELF
raw reproducibility HOLD due solely to six changing characters in the
non-alloc symbol string table from GCC temporary cc*.o names. The first
stable-link attempt then exceeded the original 15MiB artifact guard and
was rejected; no guard loosening. The final explicit compile/link stable
relative basename, lossless per-stage gzip/exact readback before releasing
self-owned raw duplicates, and sequential source materialization retained
the original C and hard budget. Original failed evidence archives retained.

No actual filesystem, permissions, identities, device, target-native HIA,
syscalls or runtime dispatch tested. Physical HIA HOLD. Existing 160
joint count unchanged. The PA-RISC C subset is an additional direct target
copied-value witness, not proof all public compat types behave identically.
