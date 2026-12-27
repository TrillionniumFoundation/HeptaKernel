# Wide multiply-divide through canonical shared product limbs

The prior verified original generic/x86-defined wide multiply-divide provider and adapter remain byte-for-byte unchanged (other ordinary callers pin their source and objects). The new separately named linked numerical provider and adapter are generated mechanically from those old candidates. The duplicate internal high-limb function and low product arithmetic are removed and both values are now fetched by actual typed calls into the independently qualified canonical wide product provider. No division algorithm, intermediate invariant, overflow distinction, adapter guard or numeric result is changed.

The linked provider source has 2,947 bytes compared with the prior 3,839 bytes. This is a source consolidation count, not a runtime performance claim. Existing prior consumers do not need to change their frozen pin; the linked provider is separately named for potential adoption review.

Reproduce using ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_wide_mul_div_linked_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The full previous wide corpus is recreated exactly. Original generic C (seven LP64 native128/forced 32-/16-bit-digit profiles), original x86 defined-inline-assembly C in three profiles, frozen prior HIA object pair, three new shared HIA linked variants and independent Python model all agree. Exact prior digest 65a5545aaacf715db9b5a5f065c3c6719eccd4b8332361739c0ed91a4d68bdb1 is reproduced for 76,014 comparisons, including 52,623 x86-fit and 23,391 generic overflow cases; 13,587 c=0 direct scalar rows. The x86-defined projection refuses all unrepresentable cases unchanged across prior plus three linked variants (93,564 calls). Original isolated generic zero and x86 arithmetic fault controls are rerun by the prior reference harness. Three actual PLT32 calls in the linked divide provider (high twice, low once) and three in its adapter (generic twice, fit once), cold equal objects, both link orders, missing either provider/typed mismatch refusals, wrong same-name shared limb carry/addend and caller remainder/fit compiled semantic mutants, and 268 other no-write adapter checks are measured.

Scope ordinary numerical consolidation; no kernel production route or privileged operation.
