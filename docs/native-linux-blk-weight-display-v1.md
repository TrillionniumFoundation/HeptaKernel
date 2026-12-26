# Explicit copied fixed-point whole-number projection

This ordinary scalar candidate computes the original numeric display
division of two distinct copied u32 fixed-point fields by 2^16.
Exact source expressions and field types are locked and the original
Git-tree path and blob verified. Both original expressions are
evaluated in local C fixtures, without executing either original
display/state routine or reading or setting any actual weight.

147,072 original C O0/O2/UBSan, independent divmod model and both cold
identical ordinary native comparisons agree. Every one of 65,536
whole bins is measured at both ends, plus 16,000 seeded full-width
values. 81,536 nonzero remainder cases and an actually compiled
wrong-shift mutation are covered.

    python tests/test_linux_blk_weight_display_v1_native.py --compiler /path/compiler --original /path/upstream --linux-git /path/pinned-linux-repository --build /path/build

No real weight, device, display, settings or control changes.
