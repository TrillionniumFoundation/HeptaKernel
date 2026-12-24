# Copied-value source evidence ledger v2

Snapshot: the #440 ordinary branch at
`32d4715a99ea1e7c88f89e2dc152dc4707962bf4`. Linux source pin:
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

The 46 lock groups contain 47 retained fixtures, 54 full source-file
identities, 421 extraction occurrences, 283 distinct source spans and
121 distinct mapped target observation spans. The 63 HIA source
candidates each have an exact object receipt. There are 22 internal
candidate objects in the actual closure v9 and three explicitly
external provider objects; that closure retains 21 real relocations.
Legacy host-orchestrated link roles are separate from direct imports.
Five independent linked candidate sources outside closure v9 include four direct callers; their typed import evidence is separately retained, not counted as combined linkage. The CRC byte provider maps only to the one-byte recurrence in the original full-buffer helper. The ledger's `kernel_source_replaced` and `production_integration`
remain false, and its kernel coverage denominator is absent.

Run at this exact snapshot plus this ledger:

    python tools/verify_linux_blk_source_evidence_v2.py --original /path/to/pinned/flattened/sources --output /path/to/ledger-build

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
