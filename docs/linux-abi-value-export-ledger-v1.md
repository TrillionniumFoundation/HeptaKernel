# ABI copied-value export qualification ledger v1

This is a read-only identity and provenance view of the existing v14 light linked provider and historic v9-v14 qualification evidence. It is deliberately **not** a new dynamic execution, live kernel ABI test, production dispatch, target HIA validation, syscall completion count, or representation of individually measured per-symbol case totals.

The verifier checks all 158 existing pinned repository identities, 29 object pairs (actual two cold ELF files per object), every HIA export declaration and function signature, and both actual 112-symbol dynamic ELF rosters. Each export maps to its source, original unit test, author, source lock, exact standalone receipt and last actual linked-suite evidence. The full v9 historical suite covers 79 exports; the other 33 are qualified in new-suite-only linked cohorts v10-v14. Historical v9's two composed suites normalize exactly one field, linked shared object identity, to the actual v9 provider when verifying their replay receipt. No other data is normalized.

Both N32 independent proof receipts are mapped to the existing exact provider objects but remain absent from the v14 joint execution; two earlier zero-export reuse suites are mapped to v13. The separately pinned cross-PR big-endian composition is not counted as an extra export or re-executed. Full current 112-export dynamic replay, physical cross-target hardware and target-native HIA remain HOLD.

Replay using the existing actual v14 cold output paths:

```
python tools/verify_linux_abi_value_export_ledger_v1.py --repo . --cold-a /path/to/v14/cold_a --cold-b /path/to/v14/cold_b
python tests/test_linux_abi_value_export_ledger_v1.py --repo . --cold-a /path/to/v14/cold_a --cold-b /path/to/v14/cold_b
```

Reversing the two actual cold input directories yields byte-identical ledger and test receipts. Five deliberate refusals independently exercise wrong provider, missing object, wrong same-name object, wrong source, and changed historical receipt; no source or provider under test is modified. The ledger SHA-256 is `5da178d5cd58b3312a3031d83d70f2cdf3af5357c6d082d10af820d5a1dc24b3`. No new native exports are introduced.
