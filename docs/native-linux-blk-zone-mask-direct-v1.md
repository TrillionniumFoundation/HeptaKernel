# Reusable ordinary typed copied size/sector mask primitives

The three new typed scalar exports accept only supplied u64 sector
and u32 size numbers. They compute the original start mask, offset
mask, and zero-offset observation. The shared subexpression
size-1 is widened to u64 before wrapping, preserving the zero-size
case and non-power-of-two behavior; this is not modulo arithmetic.
They are independent of any queue feature, configuration, live zone
or state. The prior historical copied view adapter is unchanged
except a new candidate uses three actual typed scalar imports for
its numerical mask expressions after the prior ordinary guards.
No actual feature operation or device is performed.

Two cold sets of two ELF objects are byte-identical and link in
opposite order, with three real typed PLT32 relocations.
27,792 prior original C O0/O2/UBSan, independent model, exact old
standalone object and both new links agree with the unchanged
historical transcript. There are 83,376 direct scalar calls per
historical linked corpus; an additional explicit size-only corpus
covers all 65,536 low-width sizes at five independently supplied
positions (327,680 vectors, 983,040 scalar calls per link).
70 shape and eight domain no-write refusals, real missing-provider
link, three real partial-export linker refusals, three compiled
wrong numerical provider mutations, invalid-domain bypass and typed
mismatch are checked.

    python tests/test_linux_blk_zone_mask_direct_v1_native.py --compiler /path/compiler --original /path/originals --build /path/build

No actual zone, device, flags, settings or production integration.
