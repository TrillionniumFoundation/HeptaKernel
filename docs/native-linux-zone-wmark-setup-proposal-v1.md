# Native immutable original zone-watermark setup proposal

This bounded HIA scalar slice uses original Linux 7.3.4 commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It implements
the original arithmetic section of `__setup_per_zone_wmarks`
only, using a copied aggregate lowmem page count. It does not
enumerate live zones, acquire or alter any kernel lock, publish zone
watermarks or flags, emit traces or change production selection.
The local C fixture runs the original arithmetic assignments in a
private disposable zone, including clearing a nonzero old boost.
Two actual C compilations select the highmem or movable original
condition independently. The original clamp expression uses
equivalent unsigned evaluation-once locals in the isolated C fixture.

The six u64 scalar words are mode (0=min, 1=low, 2=high, 3=promo,
4=boost, 5=validity), min_free_kbytes (0..INT_MAX), managed pages,
copied total lowmem pages (nonzero), watermark scale factor (1..3000),
special HIGHMEM/MOVABLE predicate (0/1).
Invalid inputs return UINT64_MAX; mode 5 distinguishes valid
all-ones field values from refusal. Min-free and scale domains are
from the original sysctl table. x86-64 page shift is 12; pages_min
is min_free_kbytes>>2. The multiplication by managed pages and
the original mult_frac quotient/remainder expressions preserve
unsigned modular arithmetic. Lowmem uses the original proportional
temporary; special zones cap only minimum to managed/1024 clamped
32..128. The delta still uses the original uncapped temporary/4
or scaled managed amount, whichever is larger. Boost becomes zero;
low/high/promo sequential increments wrap modulo 2^64 as in the
original source.

For the independently implemented unsigned division helper, if
d>2^63 then a u64 dividend can yield only quotient 0 or 1.
For 1<=d<=2^63, the long-division remainder is always <d, so
doubling and adding the next bit is <=2^64-1 and does not overflow.
The native loop updates quotient/remainder for each of 64 bits;
all division inputs are nonzero.

Reproduce:
```sh
python3 -I -S -B tests/linux_zone_wmark_setup_proposal_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-zone-wmark-setup-proposal-v1.json):
seven fully source-locked blobs and eighteen exact excerpts including
the original div64 and mult_frac arithmetic. Actual typed gate24
admitted one object, one ABI record, zero relocations. All 81,419
native calls matched independent wide Python and 81,408 original C
calls **per** branch profile, plus 11 adapter-only refusals.
Eleven compiled typed scalar semantic mutants were detected; two
malformed graph cases refused without writing output. The actual
protected 16KiB host pthread independently replayed all 81,419
cases on a read-only corpus with verified 4KiB caller reserve and
two actual guard faults. Raw stack 3448/conservative 14464 meets
the unchanged 16384 bound with 1920-byte margin. This is not
qualification of a real kernel/IRQ caller or production deployment.
