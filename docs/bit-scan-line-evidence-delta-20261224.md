# Additive #434 evidence delta

This delta preserves the original immutable 54-receipt ledger at its
original anchor and independently regenerates it byte-for-byte. New
anchor commit `801057039b7e9c309cfdd40bdedf0e4898d8e7cd`, exact tree
`4993a947fbd6f01e9012d728ee7304034c611264`; delta base is the previous
ledger-publication tree `36a41a102dca1a2c405cb139b2370090612e6914`.

The additive inventory records 11 new exact receipts, 13 changed HIA
source blobs (including byte-exact reused providers), 37 conservative
stack comparisons (35 pass, two hold) and 12 explicit positive typed
graph records. Source SHA mentions are recorded as evidence linkage
only, not claimed as fresh independent qualifications. Both holds are
the older connected copied pair-weight v1; direct v2 separately passes
with old machine behavior replayed and remains distinct. Guards,
independent object identity, typed connection, and production flags
are recorded separately. Nothing in this delta changes or claims
whole Linux or production acceptance.

Verify both anchors and the new inventory:

```sh
python3 -B tools/verify_bit_scan_line_evidence_delta_20261224.py --verify \
  docs/evidence/bit-scan-line-evidence-delta-20261224.json
```

Actual exact regeneration passed; a modified count copy was refused.
No historical C workload was re-executed for this ledger update.
