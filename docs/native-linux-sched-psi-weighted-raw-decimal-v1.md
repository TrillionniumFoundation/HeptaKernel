# Complete native ordinary supplied weighted numerical sample to decimal suffix

This new isolated HIA front end converts the earlier test-only supplied weighted→EMA→numeric display chain into one actual native typed sequence including the existing decimal renderer. It is exclusively ordinary supplied numeric data; no actual PSI collection, full/some selection, trigger, timer, CPU, proc, scheduler state or control occurs.

`native_linux_sched_psi_weighted_raw_decimal_v1(readbuf,mutbuf scratch,mutbuf output)->u64` accepts three disjoint supplied views of exact lengths 184/184/128 bytes. The input words are the exact earlier copied weighted table (17 u64 words), three copied prior averages, one copied missed count, one copied period word, and one independent copied total. Shape and the existing EMA missed-count/low-u32 divisor domain are prechecked before writes. The original weighted adapter's count/width/divisor refusal likewise propagates before writes. The caller then uses checked disjoint subviews and closes each loan:
- Scratch [0,24): actual existing weighted numeric output.
- [24,72): copied EMA input words constructed from original supplied values and the actual weighted quotient.
- [72,96): actual existing three EMA numeric results.
- [96,128): those three results plus the independent supplied total.
- [128,184): actual existing seven numeric display fields.

The existing native decimal suffix renderer consumes the final checked immutable range; no host arithmetic, text construction, or actual system access. Four genuine typed PLT32 calls bind the existing weighted, EMA, numeric field and decimal renderer objects. Their qualified internal math/decimal graph is unchanged; the total field is independently supplied, not synthesized from any actual state.

576 actual pinned original C weighted/EMA/field sequence and constrained libc suffix-format comparisons against two cold native linked images and exact independent complete scratch/output bytes. Forty-six shape or original numeric domain guarded refusals preserve both supplied mutable views (undefined original division is never executed). Four genuine missing-provider link negatives and a compiled wrong weighted-source selection mutant pass. Eleven native source/object identities match prior pinned receipts, no duplicate math. The C value reference uses pinned original extracted operations; libc formatting is not the full original kernel seq_printf. No actual kernel replacement or production behavior is claimed.

Replay `tests/test_linux_sched_psi_weighted_raw_decimal_v1_native.py --compiler <pin> --build <empty-dir> --decimal-root <exact-#438-checkout> --psi-original <pin> --minmax-original <pin> --math-original <pin> --time-original <pin> --loadavg-original <pin>`.
