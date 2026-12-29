# Independent chunk moments: HOLD

This is a different mutually exclusive numerical alternate from the
previous rolling packed batch8. The original input/output/mode/cap,
explicit-null versus ordinary-empty, original NMAX=5552 and two actual
typed remainder calls are retained. Each original bounded chunk computes
packed zero-seeded moments S=sum(x_i), W=sum(prefix sums), using checked
four-byte groups and scalar tail. Only once at chunk boundary does the
outer code add the initial a, initial b and n*initial_a to get the
original recurrent sums and reduce by the original modulus. Arbitrary
u16 starting halves yield a<=1481295, b<=4294773495<2^32 at 5552; at
5553 the worst b is 4296255045, so extending the chunk is not permitted.
There is no actual codec, file, network, security, device or kernel use.

Two independent cold new native objects (reverse linked) match the
prior strict-qualified native and prior batch8 native plus original C
for all 2606 historical rows and 650 boundary/noncanonical extra rows.
Six fresh actual LP64/i386 C O0/O2/UBSan profiles compare 3256 result
rows apiece, plus original changed nonnull suffix checks. 380 split
equivalences, 16 no-write rejections, six null-empty checks, 48 changed
poison suffix checks, four compiled semantic mutants (lane weighting,
previous moment, seeded contribution, NMAX+1), missing-provider refusal
pass.

Both actual 16KiB+4KiB-reserve host guards pass original 22 calls and
two stack/two input guard faults per image. The unchanged conservative
decoder gives SP4192, engineering16696, down from packed batch8
4624/17992 but still above 16384. Strict HOLD; no further tuning.
Prior same-ABI fixed-output qualification SP3472/14536 remains passed.
Actual guard success cannot override strict HOLD.

Three diagnostic matched-caller ABBA/BAAB pairs, 24 fresh processes,
312720 checked actual timing/warmup calls on all original 2606 rows:

| Pair baseline | First baseline ns/call | First moments | Hot baseline | Hot moments |
| --- | ---: | ---: | ---: | ---: |
| Original C | 1316.91 | 12850.82 | 1124.30 | 13759.32 |
| Prior strict-pass HIA | 36719.90 | 11146.00 | 43226.61 | 10747.27 |
| Prior HOLD batch8 | 10734.28 | 11816.47 | 10633.45 | 10825.14 |

Moments is ~4.02x faster than prior strict-pass HIA in its paired hot
samples, slightly slower than batch8, and ~12.24x slower than C in its
C pair. Shared-host variation is retained; first sweep is after load
and corpus preparation, not physical cache flush. Performance is
diagnostic only because strict gate failed. No adoption/production
claim or relaxation of prior acceptance.

Replay with pinned compiler, QEMU i386, original and provider bundles,
and empty build directory (/tmp suitable):

```
python3 tests/test_linux_sched_supplied_adler32_chunk_moments_v3.py \
 --compiler <pinned-compiler> --qemu-i386 <pinned-qemu> \
 --source-bundle <pinned-source> --provider-bundle <pinned-provider> \
 --build <empty-dir>
```
