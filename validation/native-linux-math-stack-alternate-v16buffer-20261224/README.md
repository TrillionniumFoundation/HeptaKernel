# Ordinary math buffer-side alternate v16buffer

37 replacement objects/55 old exact objects, 221 same external ABI,
227 exact typed edges/518 real PLT32. 199 scalar entries continue
meeting original conservative planning formula; 13 buffer HOLDs remain.
Two ordinary caller-owned wide numerical packet adapters now satisfy it:
old raw4576/4688→new3984/3968, conservative16072/16024 (original
3*(raw+8)+4096<=16384). No real kernel pointer, allocator, hardware,
state or actual device operation.

The two numerical scalar alternatives retain their original exact
high/low product calculations and original division algorithm, factoring
the latter into a private pure scalar helper so high-product call paths
no longer contain long-division loop locals. Linked variant keeps the
canonical high/low wide product object exactly byte-identical. Existing
canonical source and object pins used by other lanes remain unchanged;
this is solely the alternate graph. The packet adapters compute fit
once, refuse the original strict overflow or invalid length/type/d=0,
then compute one quotient and output the original generic sentinel/fit
flag bytes, eliminating a redundant typed quotient call in each.

Full historical 76014 division rows per route, 52623 x86-defined,
23391 original generic overflow sentinel, 13587 direct zero-addend.
All seven original GCC generic profiles and three fitting x86 profiles,
old + three new native variants, linked previous independent route,
Python wide model and exact transcript
65a5545aaacf715db9b5a5f065c3c6719eccd4b8332361739c0ed91a4d68bdb1.
Six compiled semantic mutations per route, original missing provider,
wrong-type import and original UB child controls retained.

Actual C stack guard both independent packet export routes, each
152095 full rows, new forward/reverse + original =912570 calls,
23458 no-write refusals per route/order, zero mismatches in every
positive group, one wrong-expectation detected for each route.
Actual pthread 16KiB with 4KiB verified caller reserve and both
isolated guard faults. Positive original observations retain old static
HOLD. All 221 external ABI original C replay passes. Independent
combined scalar graph qualification v14 remains its own fixed evidence;
this is not production/kernel qualification.
