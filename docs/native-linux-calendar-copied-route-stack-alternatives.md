# Ordinary supplied calendar route stack alternatives: HOLD maintained

Two independent same-ABI pure supplied numeric wrapper alternatives to the canonical #434 `native_linux_calendar_copied_route_v1`. The original #434 five-object composition is not changed or copied into this branch. All four underlying original provider objects are compiled from exactly fixed remote source bytes, including the old day-v1 comparison control, and exact external provider source identities are retained. No actual clock, RTC, timezone state, physical/privileged path or kernel target is represented.

Alternative v1 removes redundant front wrapper branches. Alternative v2 shares the two subday paths into a single typed selector call before the date-or-direct return, with one fewer typed relocation. For mode zero the equivalence is justified by exact signed64 seconds plus signed32 offset floor-day bounds [-106751991192156,106751991192155] matching the canonical day-v2 validity domain. Invalid mode >8 maps to a subday selector >5 and refuses 0; no input widening. Original numerical provider algorithms and their stack thresholds are unchanged.

Each alternative ran both baseline and candidate against the **complete exact original** 17,361 native route calls and 15,424 original C comparisons plus 588 independent edge rows, identical original corpus bytes, actual compiled wrong selector negative, and both actual protected 16 KiB host pthread stacks with 4 KiB caller reserve and two real guard faults. The same original narrow static analyzer accepts only exact register-only extension encodings; negative memory/SP forms remain rejected. Original and alternative results independently cold reproduced.

| Candidate | Raw bound | Original conservative formula | Gate |
| --- | ---: | ---: | --- |
| Canonical #434 route | 4536 | 17728 | HOLD |
| First wrapper alternative | 4344 | 17152 | HOLD |
| Unified dispatch alternative | 4296 | 17008 | HOLD |

All exceed 16,384 on the unchanged conservative gate. No closure claim, no repeated micro-tuning or lowered margin, no kernel qualification. Existing actual host guard PASS is distinct from the conservative HOLD. The same exported name in all variants requires selecting exactly one; neither variant adds a unique symbol or changes the frozen actual 148-object graph. Full Linux remains HOLD, zero production replacements.
