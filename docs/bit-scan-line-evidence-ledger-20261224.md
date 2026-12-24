# #434 scoped evidence ledger, anchored before ledger publication

Anchor remote commit `9108089f8495bb1e6c2bfc74698000982a2f8981`, tree
`7beb5a6da324c9ca7225e7cb47e6db94033162cd`. Scope is the changed receipt
and native-source/guest-assembly paths between that exact tree and
`07cefb5599f81579db2a0ef7ec3d85bdf1687294`. This is a lightweight
identity/inventory step, not a new historical model execution.

The ledger reproduces 54 exact receipt paths, each with Git blob SHA,
SHA-256, byte count, scoped receipt status, actual recorded production
flags (absence stays absence), and explicit per-field stack and typed
graph records. It also binds 59 changed HIA source or guest assembly
paths; all 59 source digests appear in at least one scoped receipt
(a digest mention is not itself an additional qualification).

- 38 isolated copied-value/metadata receipts; four bounded host bit
  scalar/bitmap receipts; three host owner/lease; two isolated QEMU
  IRQ/SMP; three opt-in original ABI host/guest; one explicit opt-in
  original build; one original provider baseline; two isolated
  multi-arena metadata or graph receipts.
- 52 report scoped PASS. Two explicitly report behavioral PASS with a
  conservative stack HOLD. **Receipt PASS does not mean kernel PASS.**
  79 recorded stack comparisons to 16 KiB: 56 pass, 23 hold, including
  historical/preoptimization implementations. The ledger does not sum
  these as disjoint coverage. Raw host bounds and guarded host-thread
  evidence are kept separate from transitive conservative stack and from
  actual kernel call-chain or IRQ deployment.
- 42 explicitly recorded positive typed graph descriptions and 35
  receipts containing protected host-thread fields are indexed. Older
  receipts using different graph fields remain available at their exact
  original paths, not inferred as gate24 results. Independent object,
  typed connection, opt-in original ABI execution, guest evidence and
  production integration are distinct layers.

Examples: the v1 unified temperature value dispatcher still has
conservative 23,536 >16,384 HOLD; the v2 11 separate original-function
entries pass at worst 10,480. The initial linked readahead chain still
holds at 17,920 although the next-window entry passes at 6,880. The
old owner/lease host-capacity measurements are not treated as real
16 KiB deployment. No default or production switch or whole Linux
acceptance is claimed.

Verify on the exact available anchor-tree Git objects:

```sh
python3 -B tools/verify_bit_scan_line_evidence_ledger.py --verify \
  docs/evidence/bit-scan-line-evidence-ledger-20261224.json
```

Actual regeneration matched byte-for-byte; a deliberately modified
receipt-count copy was rejected. The inventory is not a substitute for
the original per-receipt tests or their scoped negative controls.
