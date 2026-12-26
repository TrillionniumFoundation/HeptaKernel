# Polynomial numerical caller: direct typed mult_frac and signed divide reuse

The earlier ordinary polynomial_calc v1 candidate remains byte-for-byte unchanged, preserving exact original Linux source lock, domain/canary evidence, and frozen transcript. This new linked candidate is generated mechanically from that source by removing duplicate local multiplication/fraction guard and evaluation bodies, replacing their call sites with actual canonical mult_frac strict check and wrap-value imports. The existing explicit polynomial guard checks all strict arithmetic domains before the wrapped value provider is called. The two term/final division call sites import the canonical signed64 divide after their existing guards. Descriptor validation, 64-term/degree bounded transport, total-divider default, signed overflow refusal, and final encoding are otherwise unchanged.

Native source changes are reproducible with tools/author_linux_polynomial_linked_v1.py. New caller source is 8,186 bytes versus prior 9,625 source bytes (duplicate local fraction implementation removed; no size/performance claim beyond source count). Actual ELF external relocations: one mult_frac strict check, one mult_frac value, two signed64 divide. The prior mult_frac and signed division provider identities are exact pinned dependencies, not copied implementations.

Reproduce using ordinary HIA compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07:

    python3 tests/test_linux_polynomial_linked_v1_native.py --compiler /path/to/compiler --build /path/to/scratch

The complete previous polynomial corpus is recreated exactly (same transcript digest fdf59db8cdb1f18d0776a2625bbcc582aead07df3d19131ef655c57ee19fbf90). Original complete C/GCC O0/O2/UBSan, old independently compiled native v1, three linked native variants and independent Python model agree on all 97,925 C-defined rows. The 5,689 original undefined arithmetic rows refuse without output changes across prior + three new linked variants (22,756 calls); 10 separate original UB controls and 332 malformed no-write calls agree. Both provider-missing links and wrong import type reject; independently compiled same-name wrong mult_frac value, wrong mult_frac strict guard and wrong signed quotient providers are each detected. Two cold builds and reverse-link execution agree.

Ordinary mathematical caller consolidation only, not original Linux kernel call-site adoption or production routing. The old candidate remains as immutable evidence for future adoption review.
