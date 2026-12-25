# Arithmetic sensitivity of six ordinary stack bounds to unrelated source-declared sizes

Exact immutable semantic receipts for six recent ordinary numeric candidates were read without execution. The original engineering formula is `3*(native SP excursion + 8) + 4096`; take its maximum across every recorded positive complete candidate graph, including the existing callers/providers. The 16 KiB ordinary guard and 4 KiB reserve remain unchanged.

| Scope | Maximum recorded ordinary formula bytes |
|---|---:|
| ROR | 6,904 |
| isolated 8-bit population | 7,432 |
| sign extension | 7,480 |
| PREP/GET full provider graph | 7,960 |
| wordpart full original caller graph | 9,304 |
| interval full original composition graph | 13,624 |

Four of six maxima are arithmetically at most 8 KiB; zero are at most 4 KiB, all six are at most 16 KiB. **These are not actual target results.** A source-declared nominal target stack is not its available caller budget; the original architecture/caller entry, actual nesting and reserves are not exercised. No candidate pass/fail is inferred for another stack domain, and no acceptance threshold, actual system, or production value is changed. This makes the dimensional mismatch with the 66+6 original config metadata crosswalk explicit, without treating it as a kernel implementation or a proof of failure.
