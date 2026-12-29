# Copied zone number arithmetic through canonical typed scalar providers

This is an ordinary userspace value-only candidate, not the live block
layer or an actual zone operation. It retains the original #440
zone number/capacity/straddle source pin and historical fixture.
The new typed scalar provider checks chunk fits u32 and flag fits 0/1,
returns zero without evaluating log for inactive flag, and refuses
active zero chunk. A positive chunk calls canonical math u32 ilog2
fallback through its real typed symbol, which calls the canonical
fls32 primitive. Non-power-of-two chunk sizes retain the original
floor logarithm, and sector wrapping and u32 narrowing are unchanged.

Imported source and object identities from #442 and #434 are retained
in the receipt. Two independently compiled sets of four ordinary
relocatable objects are byte-identical and link in opposite order,
with five actual PLT32 relocations total. The original pinned C
(O0/O2), independent Python model, historical exact caller/provider
objects, and both new linked sets agree for 26,697 retained rows,
including the previous exact transcript. 196 provider domain checks,
eight adapter no-write refusals, three missing-provider link failures,
three compiled same-symbol mathematical mutations, inactive branch
bypass and typed mismatch refusal are checked. Original undefined
active zero log inputs are not executed.

Run using the original flattened pinned source set, the exact #442
math source and #434 bit source:

    python tests/test_linux_blk_zone_math_direct_values_v1_native.py --compiler /path/compiler --original /path/upstream --build /path/build --log-provider /path/linux_log2_values_scalar_v1.hepta --bit-provider /path/linux_bit_scan_v1.hepta

No kernel replacement, device access, or production integration.
