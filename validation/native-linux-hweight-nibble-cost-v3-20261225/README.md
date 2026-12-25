# Checked packed nibble population cost

Two fixed CPU rounds, each 15,024,960 timed and 1,252,080 checked preflight calls over all original 104,340 native values. Both compared HIA objects pass the complete four-export strict gate before calls. Old image is the preceding product-sum variant with original 8/16 bodies. The candidate changes only 8/16; the same-body 32/64 controls are unchanged. The C software fast and slow original configurations use the same direct caller and every result is checked.

Old/new ratios by width in the two runs: 8-bit 1.172/1.178, 16-bit 0.813/1.065 (mixed), 32-bit 0.918/0.851 and 64-bit 0.946/0.883 (same-body controls, timing variation). Original C is still approximately 1.69–1.93x faster at 8-bit and 2.87–3.42x faster at 16-bit. A scoped 8-bit improvement is observed, no stable general improvement or adoption. Original semantics and prior design stay available.
