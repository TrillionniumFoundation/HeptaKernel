# Original public ffs-family KUnit numeric vectors on the ordinary graph

The exact Linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d
`lib/tests/ffs_kunit.c` supplies eight numeric test bodies, their literal
tables and relationships. The selected source excerpt is byte-locked; ffz
uses the exact original generic complement macro. A minimal host assertion
adapter runs those unchanged numeric bodies against the separately compiled
original generic Linux C observer and the exact forward and reverse
ordinary capacity-32 HIA libraries from the independently verified
reproducible-build lock.

This is actual execution of the public numeric test bodies, not a booted
Linux KUnit runtime. The compiler attribute-const test is explicitly
excluded because it requires original compiler/type attributes rather than
runtime scalar behavior. The original undefined __ffs/__fls zero and ffz
all-ones cases are never invoked (host assertions enforce this).
LP64 copied values only, no live bitmaps or kernel effects.

All three positive arms passed all eight numeric test bodies, with 819
assertions and identical actual call counts. The prior gate-accepted
wrong canonical FLS machine provider fails two assertions, and a real
compiled single altered expected-vector control fails two. No production
or default kernel changes, no claim of full KUnit-suite acceptance.

Run tests/linux_ordinary_ffs_kunit_vectors_v1_run.py --help with the pinned
upstream source files, previously rebuilt ordinary proof output and a fresh
output directory. All executable input libraries are SHA checked against
the reproducible-build artifact lock before loading.
