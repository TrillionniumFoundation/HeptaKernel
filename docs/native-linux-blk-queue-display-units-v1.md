# Explicit copied sector and page unit display arithmetic

Three original numeric expression slices are source-locked. They
are evaluated only on copied scalar values in an ordinary C fixture,
not via any actual sysfs entry, queue, device or live configuration.
Five complete original source identities and their exact paths/blobs
in the pinned Linux Git tree are verified.

The copied sector-value display bytes differs from an earlier u32
byte limit helper: the original explicitly widens the input to u64
before shifting by nine, so large displayed values are preserved.
The sector-to-KiB expression uses floor division by two. The copied
page-count expression uses the unsigned-long LP64 shift by
PAGE_SHIFT-10; this isolated adapter accepts only the three declared
synthetic profiles 12/14/16. Other inputs return the isolated adapter
sentinel (not an original configuration decision). No original C
undefined shift or unsupported profile is executed. For these three
profiles any legitimate result has two or more low zero bits, so
the all-ones sentinel is distinct.

Two cold identical ordinary HIA objects compare against exact original
numeric C expression fixtures (O0/O2/UBSan for each profile) and an
independent integer model: 16,094 sector inputs, 32,188 scalar sector
conversion rows, and 48,570 page rows across the three profiles. Large
u64 display values, odd-sector flooring, unsigned page multiplication
wrap, 54 invalid profile refusals per link and three compiled semantic
mutants are included.

    python tests/test_linux_blk_queue_display_units_v1_native.py --compiler /path/compiler --original /path/upstream --linux-git /path/pinned-linux-repository --build /path/build

No real sysfs operations, page configuration, settings, access, display,
logs or production integration.
