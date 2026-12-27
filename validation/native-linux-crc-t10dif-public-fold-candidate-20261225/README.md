# Independent 8-basis T10 ordinary numeric candidate
Fixed #438 parent f6319d4b37566b395b12f48845fb86df8f73d2d5,
source blob 4c7db51e0f1650b7b6848358dd48afaf80b06e34 and historical
report blob 1e2753316607b9c4532efd6ec312f47c105c9e5d. Both verified locally
against the independently read remote pins. No modification of that source,
v23, or production selection.

GF(2) linearity: each bit step is shift-and-trim XOR the polynomial
selected by the prior top bit. Eight compositions remain linear. The
low byte advances to the high byte without reduction; the high byte
is the XOR of eight independently advanced basis values. Exhaustive
65,536 mix states and all 256 original table entries verify the identity;
the actual old object, candidate object and original C also execute
all 65,536 states via one zero anonymous byte and the explicit seed.

Two independent original runner cold processes produced byte-identical
receipts: 6 original sequential host profiles x 1000 assertions each
and original 1297 rows, C O0/O2/UBSan and candidate; transcript matches
historical receipt. The original guard/source/mask/cap logic is unchanged.
Both original 16KiB + 4KiB reserve runs passed 5 calls and both guard faults.
Original conservative raw 2112 -> 10456; alternate raw 2640 -> 12040,
both <=16384 with unchanged decoder/formula. The original one-bit
coefficient mutant is detected. Invalid cap/seed return BAD without
access, including NULL with invalid cap/seed in actual old/new/cost-C.
No original invalid C access.

ABBA/BAAB process pairs on the identical 1297-row synthetic corpus,
8 loops per process, 166016 timed calls total, equal checksum and bytes,
new/old 0.4169 and 0.4210; new/C O2 10.11 and 11.28. Loading, fixture
generation and untimed warm-up excluded consistently, call overhead
included. No claim of C parity in speed. No additional tuning or
selection based on this measurement.

Reproduce with Python author.py ROOT/hk_root_20261224/crc-t10-values-stage,
then run.py ROOT /tmp/receipt.json (twice independently) and cost.py ROOT.
These scripts use exact reviewed original local fixtures, not actual
storage/devices/network/security/files/kernel; only generated anonymous
numerical values. The old sequential fixture's historical filename is
reused as an already approved host adapter for the T10 body only.
