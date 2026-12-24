# Deterministic reconstruction of the admitted scalar manifest

The 247-entry manifest is now mechanically reconstructable from the exact frozen math catalog, original 124-entry ABI roster, and two previously measured alternate stack receipts. Run `python3 -B tools/rebuild_ordinary_admission_lock.py --math-catalog <frozen-v15/catalog.json> --output <fresh-output>`. It rechecks the original catalog and receipt identities, complete symbol sets, all 496 original cross-DSO stack observations, all 246 independently re-proved math-only stack observations, and the arithmetic classification of all 166 math-only names. Each admitted row must independently satisfy the unchanged `3*(raw+8)+4096 <= 16384` rule.

Actual result: 247 admitted, 43 scalar HOLD, 22 buffers excluded. The 54,598-byte reconstructed manifest is byte-identical to the committed version, SHA-256 `569d73b6537de3cea5d4cce2a9b396b8b5ecb5262a0d5a08ac35bc8c41bc17c6`. Five actual manipulated in-memory receipt controls refuse missing cross entry, forged math formula, missing math order entry, forged classification, and an over-bound row still labeled PASS. No new native execution or coverage is claimed; the evidence is independent receipt-to-contract reconstruction, not actual kernel qualification.

Evidence: `docs/evidence/native-linux-ordinary-admission-lock-rebuild-v1-20261224.json`.
