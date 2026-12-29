# Copied-value source evidence ledger v1

Snapshot: the #440 ordinary branch at
`992ccda39c3ffa5f52863a0d367407b33a817be7`. Linux source pin:
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

This ledger is a traceability index, not a new kernel implementation,
whole-Linux coverage estimate or production acceptance. The reviewed
map explicitly assigns copied candidate target observations to their
source-lock groups. Each exact pinned source file, original fixture,
byte start/end, line start/end, source span digest and occurrence is
verified. Three legacy locks' original signature selection (including two
separate metadata configurations) are reconstructed, not treated as
unknown spans. Source excerpts included only as oracle prerequisites
have role `oracle_support`; mapped observations have role `copied_target`.
Repeated spans across source-lock groups are deduplicated by source
path and exact byte interval. A target can be a macro or helper, even
when it is not a separate original externally callable function.

The 41 lock groups contain 42 retained fixtures, 48 full source-file
identities, 355 extraction occurrences, 249 distinct source spans and
107 distinct mapped target observation spans. The 55 HIA source
candidates each have an exact object receipt. There are 20 internal
candidate objects in the actual closure v8 and three explicitly
external provider objects; that closure retains 19 real relocations.
Legacy host-orchestrated link roles are separate from direct imports.
The ledger's `kernel_source_replaced` and `production_integration`
remain false, and its kernel coverage denominator is absent.

Run at this exact snapshot plus this ledger:

    python tools/verify_linux_blk_source_evidence_v1.py --original /path/to/pinned/flattened/sources --output /path/to/ledger-build

The verifier insists on the exact source-lock and candidate rosters.
It independently reconstructs all fixtures and the full logical ledger
from small published shards. `receipt.json` lists each shard's size,
SHA-256 and Git blob SHA-1, plus the reconstructed canonical ledger SHA-256.
Compare generated receipt and shards to the retained files. Two runs
reproduced byte-identical ledger and receipt. Negative controls use
in-memory changed-source, fixture, HIA source and closure-lock bytes
through the same verifier; no external data is modified. Any later
candidate requires a new ledger version.

This index does not assert that supporting macros are migrated, that
all source targets have a one-to-one ABI, or that original Linux
production code is replaced. No kernel build or real device access.
