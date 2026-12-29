# Synthetic copied BE number through canonical typed getters

This is a replacement candidate for the old copied numeric decoder's
local byte loop only. It never handles a real disk or metadata record.
The original pinned function/fixture and historical object remain
unchanged. Marker 0 or >8 still returns zero with the illegal-length
diagnostic field. A legal positive marker with too little copied
input is refused before reads or writes. Extra tail is ignored.
Input/output views must be disjoint and exact prior shape rules hold.

Width 1 reads one byte, widths 2/3/4/6/8 call canonical ordinary
BE16/24/32/48/64 getters. Width 5 combines a BE32 getter with a
trailing byte; width 7 combines BE32 and BE24. In particular the valid
eight-byte value 2^63 is not mistaken for a provider error: the
input extent was proven sufficient before the call. All five exact
typed provider exports belong to a single fixed #438 object.

Two cold sets of two ELF objects are byte-identical and link opposite
orders with eight actual PLT32 relocations. 29,896 historical rows
compare original C O0/O2/UBSan, independent model, previous exact
standalone object and both new links. The transcript is identical;
16,518 provider calls per linked corpus, 998 legal high-bit values,
46 shape and 36 valid-marker-short extent no-write refusals. Real
missing provider link, five wrong-endian compiled same-symbol
provider mutations, invalid-marker/single-byte and short-extent
bypass, and typed mismatch controls retain the old domain.

    python tests/test_linux_blk_ldm_number_direct_v1_native.py --compiler /path/compiler --build /path/build --original /path/upstream --provider /path/linux_unaligned_fixed_v1.hepta

No actual record parsing, repair, device interaction or production integration.
