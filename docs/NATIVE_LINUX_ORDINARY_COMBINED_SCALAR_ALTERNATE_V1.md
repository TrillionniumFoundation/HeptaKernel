# Ordinary 290-scalar alternate math provider: actual 16KiB host pass, conservative HOLD

The old combined C ABI and precise 16KiB failure receipt remain frozen.
This separate experiment uses exactly the two alternate ordinary math
objects published by #442 at 417ba2067d9c020377b5ada11315b2dfb4bfd67a.
Ninety other original math objects remain exact. All 221 typed math
declarations match the original catalog, and the 33 shared definitions
with the ordinary extension retain exact original source/object/ABI
identities. The 22 buffer-related entries remain excluded from the
combined scalar corpus.

The exact previously held 290-symbol C executable, original extension
ELFs, identical 5,238-row corpus and original 16KiB/4KiB protected
pthread gate are reused byte-for-byte. Only the separately named math
DSO file differs inside new isolated test directories. All four combinations
of extension order and alternate math order actually pass all 290 distinct
scalar entries, zero mismatches, same caller reserve, two tested guard
faults, one math provider, one extension and zero old combined-pack loads.
That is 20,952 actual native calls. Both same-run historical math controls
still fail with SIGSEGV, reproducing the old gate failure. No previous
failure receipt or original provider is rewritten, and no new source
migration, buffer evaluation or arbitrary candidate is admitted.

**The actual local 16KiB ordinary host gate now passes for this alternate
provider; the original conservative engineering bound remains HOLD.**
The separate fixed math static receipt's maximum raw/internal estimate
is 7,184 bytes, and applying the previous ordinary policy
3*(raw+8)+4096 is 25,672 bytes, which exceeds 16,384. This is not a
conservative 290-entry stack approval, a new kernel/interrupt callchain,
typed gate32 extension, or production substitution. Whole Linux remains
HOLD.

Run `tests/linux_ordinary_combined_scalar_alternate_v1_run.py --help`
with the prior complete HOLD output, exact original and alternate math
packs, fixed alternate static receipt and a new output directory.
The independent positive and historical negative outputs are preserved.
