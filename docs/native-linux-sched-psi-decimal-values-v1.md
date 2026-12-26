# Copied PSI numeric format suffix, LP64

This ordinary HIA adapter accepts seven supplied little-endian u64 fields (56 bytes), exact 128-byte output view, and fractions 0..99. It validates every fraction and both view sizes before writing. Output is the numeric format suffix `avg10=... avg60=... avg300=... total=...\n` from the pinned original literal, deliberately excluding the actual PSI some/full selection and leading label. It returns the bytes written, no NUL, preserves untouched output bytes; invalid views/fractions refuse with -EINVAL and no writes.

Three actual typed calls use the #439 shared decimal pair provider and one binds the #438 canonical decimal offset adapter. The transitive decimal quotient provider is the exact #442 div_u64. No duplicate decimal math, actual PSI access, process/state access, timer, or file operations are implemented.

Two cold compiler outputs and shared links match. 4,096 comparisons (1,024 arbitrary valid numeric fields including maximal unsigned widths, plus 3,072 copied raw→previous field adapter→new renderer). Three C original field reference variants and three constrained LP64 snprintf variants independently agree in their respective domains. The original format literal and field extraction are verified against the pinned Linux source, not a claim of complete kernel seq_printf execution. 11 no-write negatives, all three missing provider link refusals, and a compiled numeric-label mutant passed.

Replay: `tests/test_linux_sched_psi_decimal_values_v1_native.py --compiler <pin> --build <empty-dir> --decimal-root <exact-#438-checkout> --psi-original <pinned-source> --time-original <pinned-source> --math-original <pinned-source> --loadavg-original <pinned-source>`.
