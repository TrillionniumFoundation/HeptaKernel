# Third additive #434 evidence delta

The immutable original 54-receipt anchor and later 11- and
7-receipt deltas remain unchanged and are independently regenerated
byte-for-byte before this inventory. New anchor remote commit
`0070bdcc41903d8876cb87a5c16fc66dd350c390`, exact tree
`f1fa32f3250acfeae7b5f4e64104f2e664cc67a0`, previous ledger
publication tree `ff3230f3d48fb43708a2b17d1c76029be4d1edd2`.

Six added scoped receipts and four added HIA source blobs are
bound by exact Git blob, SHA-256, byte count and source-digest
mentions. Two receipts add original architecture evidence to
unchanged machine objects without introducing any new symbols.
Fifteen recorded isolated conservative stack comparisons pass
16 KiB; six positive typed graphs and six protected-host-thread
receipts indexed. Three receipts have true original i386
userspace evidence and distinguish it explicitly from an
i386 HIA backend, which is not claimed. All three earlier
inventories, source identity, stack HOLDs, guard and isolated-vs-
production distinctions remain intact.

This is an inventory, not a new historical execution and not
a disjoint coverage sum. No whole Linux or production acceptance
claimed. Modified count refusal actually tested.

```sh
python3 -B tools/verify_bit_scan_line_evidence_delta3_20261224.py --verify \
 docs/evidence/bit-scan-line-evidence-delta3-20261224.json
```
