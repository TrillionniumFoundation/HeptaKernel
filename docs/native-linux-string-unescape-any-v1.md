# Ordinary UNESCAPE_ANY header wrappers

The two original Linux header inline functions string_unescape_any
and string_unescape_any_inplace are implemented as thin actual native
typed calls to their previously qualified ordinary bounded unescape
providers. UNESCAPE_ANY is exactly the original four-bit combination,
15. The single-buffer variant passes a zero budget exactly as the
original header and does not invent a disjoint alias.

The test extracts both exact original inline functions and flag
expression from the locked header; the actual original C body and its
original hex/ctype source dependencies remain unchanged. Across 2,133
guarded valid rows, 6,399 original C comparisons include output
bytes, terminators and canaries. Two malformed ordinary adapter inputs
refuse unchanged. Two actual wrapper PLT32 call relocations resolve in
a five-module graph with no final relocations. Removing the unescape
core fails linkage. The independently compiled wrong flags variant
omits UNESCAPE_SPACE, leaving every other module byte-identical, and
both actual wrappers detect the incorrect retained slash.

Replay:
```sh
python3 -B tests/linux_string_unescape_any_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production kernel dispatch and full Linux acceptance remain HOLD.
