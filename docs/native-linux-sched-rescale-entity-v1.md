# Native copied EEVDF signed reweight value ratio

Original Linux `rescale_entity` arithmetic and pinned LP64
`div64_long/div64_s64`, on explicit copied values only. No actual task
priority, weight, queue, entity or scheduler mutation is performed.

Input 56 LE bytes: old/new weight in nonnegative signed-long domain
(new nonzero), signed lag bit pattern, relative deadline bit pattern,
relative protection bit pattern, two explicit boolean relative flags.
Lag multiplication must be representable as signed long; overflow is rejected
before writes. The original deadline and vprot multiplications are unsigned
u64 modulo, then converted to signed division's input, which truncates
toward zero. Relative flags independently select whether to replace each
copied field. Output 24 LE bytes: new lag, deadline, protection bit patterns.

Replay:
```sh
python3 tests/test_linux_sched_rescale_entity_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/rescale-entity --fair-original /path/fair --pelt-original /path/pelt
```

8,984 original C O0/O2/UBSan/HIA/model accepted cases, 3,879 negative lag
results, 7,402 original-domain and 70 shape refusals, four compiled mutants,
byte-identical cold native object. No runtime reweight or production switch.
