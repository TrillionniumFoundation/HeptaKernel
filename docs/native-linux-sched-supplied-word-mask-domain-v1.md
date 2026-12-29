# Anonymous word masks: full numerical domain argument

This supplements the pinned original generic scalar bit-mask and separate scalar macro/projection receipts. It is an argument about supplied integer numerical values. It runs no C/native subject code, concerns no actual memory or scanning, and does **not** constitute an exhaustive native machine code proof or kernel acceptance.

Let each byte v be 0..255. Read the anonymous integer's byte significance from least to most significant, not a memory address. For generic LE subtraction by REPEAT_BYTE(1), write incoming borrow b in {0,1}. The intermediate is v-1-b. The low eight bits, AND with ~v and 0x80, set the raw marker exactly if v=0 or v=1 and b=1. Those are exactly the cases of outgoing borrow=1. The initial borrow is zero. Hence the first raw marker is exactly the least-significant true zero byte. Later raw markers may be carry/borrow spill at v=1; their original numeric value is preserved, not corrected to an exact zero mask.

For generic BE raw addition, the low byte adds 255 with zero incoming carry, and subsequent bytes add 254 plus c. At the base its low-eight-bit value equals the LE intermediate modulo 256, and carry out equals 1-outgoing LE borrow. For subsequent bytes, given c=1-b, v+254+c=v-1-b+256. Thus low bytes match and outgoing carry is the complement of the outgoing LE borrow. AND with ~(v|127) is the same high-bit predicate. Base plus complete two-state transition covers any sequence of four or eight byte values: both generic raw formulas have the same raw mask, which is nonzero iff a true zero exists.

For BE prep, (v&127)+127<=254 on each byte, so no carry propagates between bytes; complement after OR with (v|127) is exactly 0x80 for v=0 and zero otherwise. This yields exact true-zero high bits. For LE prep raw is intentionally unchanged.

For any nonzero high-bit raw mask, let first bit be at position 8i+7. Then subtract-one clears that bit and flips all lower bits, leaving higher bits identical; AND with ~raw yields exactly 2^(8i+7)-1. Right shift seven yields 2^(8i)-1, a mask of preceding byte significance values. The two original generic LE find formulas need only the 4 or 8 possible such values, including zero when i=0. The 32-bit signed-long addition remains strictly below 2^31. Generic BE find uses the highest exact marker, and original generic BE zero_bytemask then selects precisely bits above that marker. Original 64-bit distinct scalar projection's lowest marker is the original zero-based FFS value, divided by eight; it does not repeat the generic create projection.

The machine-checkable finite evidence is 256 base transitions + 512 higher transitions, 256 prep byte checks, exhaustive 15+255 nonzero high-bit masks at the two widths. The induction is mathematical and explicitly distinguishes all 2^32/2^64 numerical word inputs from finite experimentally tested native/C rows. No new original C sample or native sample is claimed. Prior locked empirical receipts remain unchanged.

Run:
```
python3 tools/prove_native_linux_sched_supplied_word_mask_domain_v1.py \
 --source-bundle /path/to/pinned-bundle --out /path/to/receipt.json
```
