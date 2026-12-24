# Exact ordinary scalar admission progression (v1–v5)

This read-only evidence join pins 30 source/receipt files across five distinct historical alternate versions. It independently checks each original 290 scalar roster, exact prior ABI preservation, monotone admitted symbols, individual original/alternate stack bounds and arithmetic-only exclusions, exact C manifests/headers, four actual C and four original full-corpus replay receipts, and the two genuine historical old-math failures per version. No new native execution or cumulative independent scope is claimed.

| Alternate | Admitted | Scalar HOLD | Actual admitted calls | Full-corpus actual calls |
|---|---:|---:|---:|---:|
| v1 | 247 | 43 | 20,656 | 20,952 |
| v2 | 249 | 41 | 20,668 | 20,952 |
| v3 | 252 | 38 | 20,692 | 20,952 |
| v4 | 256 | 34 | 20,720 | 20,952 |
| v5 | 261 | 29 | 20,748 | 20,952 |

All profiles exclude 22 buffers. The bound remains 16,384 bytes under the original 3x+4KiB rule; all actual guarded callers retain their separate 16KiB/4KiB observations. The ledger distinguishes independently re-proved admitted entries from arithmetic-only over-bound entries explicitly for all 290 names, and tracks each first admission, so repeated operations across versions do not masquerade as new coverage. Four negative controls (nonmonotone admission, ABI alteration, wrong actual guard, wrong call count) actually reject. Full 290 conservative, actual kernel caller, default/production and whole Linux remain HOLD.

Reproduce `python3 -B tools/ordinary_admitted_progression_v5.py --output <fresh-output>`. Evidence `docs/evidence/native-linux-ordinary-admitted-progression-v5-20261224.json`. Version-specific real proof/consumer receipts remain authoritative and unchanged.
