# Exact offline v3 ordinary external replay

This separate opt-in make target does not alter the v1/v2 profiles, original typed gate, default build, required CI, or production:

```sh
make -f tools/ordinary-admitted-scalar-v3.mk verify \
  ALTERNATE_OUTPUT=/absolute/qualified-v3-four-pair-output \
  PREVIOUS_COMBINED_OUTPUT=/absolute/frozen-combined-corpus-output \
  ORIGINAL_MATH_CATALOG=/absolute/original-v15/catalog.json \
  OUTPUT=/absolute/fresh-output
```

The entry checks 28 exact fixed source/receipt paths (byte count, SHA-256 and Git blob), the original catalog and corpus, and all eight exact v3 DSO identities before output. It separately runs and checks the mechanically reconstructed 252-name manifest including five mutation controls, the actual guarded C scalar consumer, the four original copied linear numerical test bodies, and the actual guarded C++17 consumer. Git remote protocols disabled during the replay. Actual complete local execution: 20,692 native C calls, 20,692 native C++ calls, 384 linear native calls, 84 linear original C calls; all four stages passed. No hosted execution claimed.

The separate controls runner `tests/linux_ordinary_admitted_entry_controls_v3.py` takes the same three input options, actual prior entry output, and fresh control output. Wrong catalog/corpus/provider/existing output all refuse before staging, retaining the previous actual receipt. Changing only the last record index or arity after 5,172 valid rows each refuses before any native call. 38 scalar conservative HOLD and 22 buffer exclusions remain; header is not a security boundary. Full 290 conservative, actual kernel caller, production and full Linux remain HOLD.

Evidence: `docs/evidence/native-linux-ordinary-admitted-entry-v3-20261224.json`, `docs/evidence/native-linux-ordinary-admitted-entry-controls-v3-20261224.json`.
