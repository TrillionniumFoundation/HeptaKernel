# Original C vs HIA anonymous glyph scalar numerical performance

The four exact previously qualified numerical exports, original macro and
function bodies, their fixed source lock and all 4,164 rows are unchanged.
Nine root reference paths were read back by Git blob from fixed #438
ed0ee82a3807af059152c54fa9fd13ec85c0c921 and match local blob/SHA256 pins.
The root source/object and full input/output transcript hashes are
unchanged. The initial measurement used those exact local pins; after
remote readback, the reference commit metadata was bound without modifying
timings. No new function implementation is introduced.

Actual original x86-64 C O0/O2/UBSan-trap checks pass all four values in every
row (49,968 fresh C checks). The O2 original C wrappers accept the same
represented uint32 values as the frozen HIA native exports and use a
numeric pack for byte-offset/mask; no offsets are used as actual addresses,
no actual glyph data/rendering or font/device operation occurs. HIA's seven
out-of-domain u64 checks are repeated separately (all reject), and invalid
values are never cast into original C. The C baseline does not add HIA's
input validation; no claim that equal validation work is performed.

Two ABBA/BAAB orders in eight fresh processes use a single identical C
function-pointer comparator per arity/function, checking each returned
number. All 43,039,104 timed and warmup calls matched the unchanged
reference. Cold here means first function-specific corpus sweep after
process startup/dlopen/corpus preparation, not artificially flushed
physical caches. Hot means the median of five 64-pass timed samples after
first sweep and two warmup passes. Shared host timing variation is retained.

| Function | C first sweep ns/call | HIA first sweep ns/call | C hot ns/call | HIA hot ns/call |
| --- | ---: | ---: | ---: | ---: |
| pitch | 3.13 | 6.60 | 1.49 | 5.15 |
| size | 1.70 | 7.63 | 1.47 | 8.07 |
| bit pitch | 1.69 | 5.33 | 1.45 | 5.72 |
| numerical position+mask | 1.92 | 11.06 | 1.88 | 12.24 |

HIA is slower on all four numerical microbenchmarks in both conditions.
Performance gate remains open; no original correctness acceptance,
previous stack proof or candidate source is changed. No actual kernel,
device, resource, font display, real address use or production performance
claim is made.

Replay using pinned compiler, fixed root reference tree, empty directory:

```
python3 tests/benchmark_linux_font_glyph_scalar_supplied_original_v1.py \
 --compiler <pinned-compiler> \
 --reference-root <fixed-root-reference-tree> --build <empty-directory>
```
