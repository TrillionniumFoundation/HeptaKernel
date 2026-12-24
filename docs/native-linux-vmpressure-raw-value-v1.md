# Copied VM pressure raw percentage (isolated numeric candidate)

Two explicit copied unsigned LP64 input counts, scanned and reclaimed, are
used only to calculate the raw arithmetic percentage. No real memory state,
memcg, scheduling, reclaim, thresholds, configuration, level classification
or events are read, written, or invoked. It changes no production path.

The exact arithmetic excerpt of Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`mm/vmpressure.c::vmpressure_calc_level` is locked. The original C fixture
observes the private local percentage immediately at the original out label,
before debug and level logic. The original unsigned operations are preserved.
If reclaimed >= scanned the original result is zero. Otherwise let
M=2^64, s=scanned, r=reclaimed, scale=(s+r) mod M. A zero scale is undefined
in the C division and refused as UINT64_MAX, never evaluated by the native
division. On the remaining defined domain, s>r and s>0. Then
q=((r*scale) mod M)/s, rounded down, satisfies 0<=q<scale because reduction
cannot increase r*scale and r<s. The raw pressure scale-q is between 1 and
scale; subsequent mod M reduction cannot increase the product by 100.
Consequently the defined final integer result is always 0..100, and the
UINT64_MAX refusal sentinel cannot collide with a defined output.

The full shared six-export div64 provider is materialized byte-exact from
#442 `295ae1c1adec44decc355b1ed949c70a980ae798`, not reimplemented.
Its actual compiler object matches that independent receipt. The actual gate24
admitted two objects, eight typed records, two relocations. Nine real compiled
semantic mutants (including the same-ABI erroneous shared provider) were
detected and three malformed graphs refused without output writes.

79,109 actual HIA calls match the independent wide model; 78,106 additionally
match actual original C UBSan; 1,003 undefined zero-scale adapter refusals
are not invoked by C. Three original UB controls separately fail UBSan with
division-by-zero diagnostics. 33,244 defined zero-fast-path calls, 24,519
defined cases include unsigned wrap; maximum observed defined value 100.
Actual loaded machine text was checked. The first replay detected unsupported
DIV in the inherited stack decoder; this local audit accepts only the exact
physical register encoding 48f7f1, `div rcx`, with implicit rax/rdx results.
Memory and other register forms are refused, signed IDIV remains unadmitted,
and shared analyzer source is unchanged. Actual raw stack 1,784, conservative
9,472 <= 16,384. Actual protected 16 KiB pthread replay of all 79,109 rows,
4 KiB caller reserve and two guard faults passed; this is not kernel
deployment or full Linux acceptance.

```sh
python3 -B tests/linux_vmpressure_raw_value_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Bindings and actual replay receipt: `docs/evidence/native-linux-vmpressure-raw-value-v1.json`.
