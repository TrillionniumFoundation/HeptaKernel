# Explicit offline complete ordinary 290 scalar acceptance recipe

This isolated opt-in make target runs the v14 complete ordinary scalar profile without changing existing gate32 or default/required CI and production:

```sh
make -f tools/ordinary-admitted-scalar-v14.mk verify \
  ALTERNATE_OUTPUT=/absolute/qualified-v14-output \
  PREVIOUS_COMBINED_OUTPUT=/absolute/frozen-combined-corpus-output \
  ORIGINAL_MATH_CATALOG=/absolute/original-v15/catalog.json \
  OUTPUT=/absolute/fresh-output
```

Before staging, fixed28 source/receipt identities (size/SHA-256/Git blob), original catalog/corpus and all eight exact v14 DSO identities are checked. Four actual local stages: mechanical all290 manifest with five controls; new C actual20,952 guarded calls; new C++17 actual20,952 guarded calls; exact original four copied linear numeric KUnit bodies via host array traversal and ordinary scalar providers,384 native plus84 original C calls, same original historical transcript. Both C/C++ directly use all290 scalar names; actual16KiB thread stack with verified4KiB caller reserve and two real guard faults per pair. No buffer is admitted by the scalar profile. Git remote protocol disabled for the actual recipe, not a hosted CI run.

Separate real controls `tests/linux_ordinary_admitted_entry_controls_v14.py`: wrong catalog/corpus/provider/existing output refuse before staging, prior report unchanged. Last-row index or arity corruption after 5237 valid rows refuses before any native call. Evidence `docs/evidence/native-linux-ordinary-admitted-entry-v14-20261224.json`, `docs/evidence/native-linux-ordinary-admitted-entry-controls-v14-20261224.json`, `docs/evidence/native-linux-ordinary-admitted-linear-kunit-v14-20261224.json`. Full ordinary scalar old conservative gate PASS, 0 scalar HOLD, 22 buffer exclusions; actual real kernel call chain, full math including buffers, default/production and whole Linux remain HOLD.
