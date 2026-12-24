# Independent v7 ordinary external stack proof

All 496 original 124 cross-DSO stack observations reproduced on four real v7 loaded library pairs, max 15,568, exact eager GOT. Same old ordinary direct-call decoder with previously tested exact register-only extensions (no new expansion) independently reproves all 148 arithmetic-within math-only scalars, 296 actual observations on both v7 ELF orders, max 16,288. No missing/unproved entry.

Six newly eligible ordinary values: exact #434 independently published signed width round-closest flags raw3000=>13120 and value2520=>11680 (same bounds in full pack as standalone); minmax explicit type flags2632=>12016/value3496=>14608; mixed round-closest original value2936=>12928/linked value3048=>13264. Total 124+148=272, 18 scalar HOLD and 22 buffer exclusions. Original rule unchanged 3*(raw+8)+4096<=16384; no new C profile implied solely by this proof. Full conservative 290, actual kernel, production and whole Linux remain HOLD.

Runners `tests/linux_ordinary_cross_dso_alternate_stack_v7_run.py`, `tests/linux_ordinary_math_alternate_within_stack_v7_run.py`; evidence `docs/evidence/native-linux-ordinary-cross-dso-alternate-stack-v7-20261224.json`, `docs/evidence/native-linux-ordinary-math-alternate-within-stack-v7-20261224.json`.
