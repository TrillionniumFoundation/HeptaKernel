# Copied readahead window integer values (isolated candidate)

These two functions return only numerical window sizes from explicit unsigned
64-bit values. They execute no file query, I/O, page operation, real readahead
state transition, configuration lookup or permission decision. No default or
production routing changed.

The byte-locked upstream source is Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, including the actual
`get_init_ra_size`, `get_next_ra_size`, roundup macro and exact LP64 fallback
dependencies. The C oracle uses a private scalar-only copy of the size field.
The initial window requires 1 <= size <= 2^63; zero or a value greater than
2^63 is undefined in the original roundup and the adapter returns zero. Zero
is also a valid result for defined inputs with max zero, so the input predicate
must be checked to distinguish adapter refusal. The next window covers all
unsigned inputs and preserves the original strict versus inclusive comparisons.

The shared log2 provider is materialized byte-for-byte from #442 commit
`dda5b0f47e9d3f5f708390276fc1b3f302db1db3`, not reimplemented. Its complete
typed bit-scan dependency was already present in this line. Both objects
recompile twice and exactly match independently recorded object hashes.
Actual positive gate24: three objects, 19 ABI records, three relocations.
Twelve compiled semantic-mutant controls (including one accepted wrong
same-ABI shared provider) are detected; three malformed graph controls refuse
without writing output. Actual loaded text equals linked text.

96,616 machine calls agree with independent arbitrary-precision models;
91,030 calls additionally agree with original C UBSan, and 5,586 undefined
initial inputs are refused without invoking the original C. Actual protected
16 KiB host pthread replay covers the full corpus, 4 KiB reserved canary and
two guard faults. The inherited stack analyzer initially rejected MOVSXD.
The local replay accepts only the byte-checked 4863c0 register encoding
`movsxd rax,eax`, never a stack-pointer or memory encoding; shared analyzer
source is unchanged. **Initial window raw 4,600, conservative 17,920 > 16,384:
HOLD.** Next window raw 920, conservative 6,880: scoped PASS.
The host-thread result does not override this bound. Full Linux acceptance
and real kernel deployment remain HOLD.

Reproduce with the qualified compiler pair and upstream pinned source files:

```sh
python3 -B tests/linux_readahead_window_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

See `docs/evidence/native-linux-readahead-window-values-v1.json` for each
binding, result and preserved failed-run hash.
