# Copied temperature unit values (isolated signed arithmetic)

Only explicit unit-selection and signed LP64 bit-pattern inputs are used.
No thermometer, sensor, device, real system query, configuration, permission
or state is accessed. No production path changes.

The actual 11 original temperature functions from Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` `include/linux/units.h`, plus
the exact DIV_ROUND_CLOSEST alias and macro, are byte-locked. Operation
codes 0 through 10 correspond in original source order to milli Kelvin
to milli Celsius, milli Celsius to milli Kelvin, Kelvin to milli Celsius,
milli Celsius to Kelvin, deci Kelvin to Celsius, Celsius to deci Kelvin,
deci Kelvin to milli Celsius with offset, deci Kelvin to milli Celsius,
milli Celsius to deci Kelvin, Kelvin to Celsius, Celsius to Kelvin.

For the constant-affine operations let original intermediate be t*a+b,
a>0, and L=-2^63, H=2^63-1. The adapter computes the precise intersection
of [ceil(L/a), floor(H/a)] for the multiply and
[ceil((L-b)/a),floor((H-b)/a)] for the following bias. If the original
rounds with positive integer denominator d, intersect again with
[ceil((L+d/2-b)/a),floor((H-d/2-b)/a)] (integer halves); this is precisely
the signed range at which the actual sign-dependent pre-division add or
subtract is defined. For the arbitrary-offset variant first prove
L<=100*t<=H, then compare the signed product against L+offset for
nonnegative offset or H+offset for negative offset. The comparisons
use signed-order keys on unsigned bit patterns, and only the validated
arithmetic then runs. The original signed rounding truncates toward
zero after adding half to positive numerator or subtracting otherwise.
The existing signed division object from #442
`295ae1c1adec44decc355b1ed949c70a980ae798` is reused byte-exact and
recompiled with the independent object hash. There is no new generic
division implementation. Invalid profile/definedness returns false
from the separate validity function and zero from value; zero is also
a legitimate defined result, so validity cannot be inferred from value.

40,821 actual rows exercise both HIA functions (81,642 calls), agree
with independent arbitrary-precision sequential original-step checks,
and 30,481 defined rows also agree with actual original C UBSan.
10,340 invalid rows never execute original UB. Eleven actual original
UBSan subprocess controls (one per operation) fail with signed integer
overflow. Nine compiled semantic controls (including one same-ABI
shared provider mutation) detected, three malformed typed graphs
refused; actual gate24 two objects, nine typed records, one relocation.
Actual loaded text checked. Four early failed-replay hashes preserved.
Local stack analyzer accepts only actual CQO 4899 and IDIV 48f7f9 rcx
encodings, rejecting nonmatching stack and memory forms; no shared
analyzer change.

Validity raw 3,576 / conservative 14,848 <=16,384 PASS.
**Combined value entry raw 6,472 / conservative 23,536 >16,384 HOLD.**
Actual protected 16 KiB host pthread replay of 81,642 calls, 4 KiB
caller reserve and two guard faults passed but does not override the
conservative gate. Full kernel deployment remains HOLD.

```sh
python3 -B tests/linux_temperature_units_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-temperature-units-values-v1.json`.
