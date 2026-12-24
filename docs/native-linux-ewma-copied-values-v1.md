# Generic copied EWMA arithmetic (isolated numeric candidate)

Only explicit copied LP64 numbers enter the three scalar functions:
profile validity, numeric add proposal, and numeric readout. The add
function returns a number, not a mutation of an EWMA object. No real
statistics, scheduler, configuration, shared state, memory ordering,
locks, or concurrent updates are read or performed. No production change.

The original `DECLARE_EWMA` macro from Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`include/linux/average.h`, and its exact ilog2 fallback source, are
byte-locked. The explicit copied profile consists of precision p in
0..30, and exponent w in 0..63, representing original reciprocal
2^w. Every one of the 31*64=1,984 profiles is instantiated from the
original macro in the actual original C oracle. Original READ_ONCE and
WRITE_ONCE are private-fixture local read/assignment only; no concurrency
or original memory-order semantics are claimed. Fixture static asserts
preserve the original compile-time BUILD_BUG_ON predicates. Invalid p=31
and non-power-of-two reciprocal 3 fail actual C compilation.

For copied old internal i and new value v: if i==0 the original result
is (v*2^p) mod 2^64. Otherwise it is
((i*(2^w-1)+v*2^p) mod 2^64) / 2^w, rounded down. Readout is i / 2^p.
All original unsigned wrap is retained. Invalid p or w returns UINT64_MAX
from the value functions and profile-validity returns false. Since the
full original defined domain includes UINT64_MAX results, callers must
use the independent input-profile validity result, not infer refusal
from the returned bit pattern. No original function evaluates an
out-of-domain shift.

104,676 actual native calls matched the independent model:
34,892 add, 34,892 read, 34,892 profile checks. The original C macro
generated all 1,984 profiles; 67,616 actual UBSan original calls
(33,808 add and 33,808 read), with all 3,252 invalid adapter calls
excluded. Original macro negative profile compile controls both failed.
Eight actual compiled semantic mutations were detected; two malformed
graphs refused without writing output. The actual typed gate24 admitted
one object, three records, zero relocations. Exact loaded native text
was checked. Actual raw add/read/profile stack = 1,096/920/872 and
conservative = 7,408/6,880/6,736 <=16,384. Actual protected 16 KiB host
thread replayed every native call with 4 KiB verified caller reserve and
two guard faults. Full kernel deployment remains HOLD.

```sh
python3 -B tests/linux_ewma_copied_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-ewma-copied-values-v1.json`.
