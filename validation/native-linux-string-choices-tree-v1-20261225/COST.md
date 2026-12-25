# Fixed CPU same-caller cost

Two fresh runs on CPU8 each check 8,304,768 timed calls covering every original label/capacity row: 9,660 successful and 17,079 short no-write input cases. Original C returns its fixed literal, with an explicit common cap-check/NUL copy adapter; all 16 bytes including poison and returned length/refusal are checked each call. C O0/O2/UBSan are verified, C O2 timed. Three invalid adapter-only cases stay in original semantic validation, not timed.

Paired median tree/old ratios: early selectors 1.015/1.061 (mixed, slower median); late selectors 0.840/0.833 (all twelve pairs faster); plural 1.104/0.960 mixed. Tree/C ratios remain 7.56/8.18 early, 6.87/7.53 late, 2.02/2.23 plural. Reducing maximum selector comparisons helps late cases, not uniformly the complete caller. Original C performance still HOLD, original candidates and production unchanged. This is only anonymous literal values, not actual state, permissions, logs or a system.
