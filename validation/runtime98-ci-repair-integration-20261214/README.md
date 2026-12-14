# Runtime98 CI repairs with original evidence

This integration starts from `8e6a821b010d1954c0554dfd10cea13a91554f8d`.
Every existing file is retained except the two reviewed workflow consumers.
The original-assembly preflight runs after checkout/tool setup and before HIA
provider builds; helper/docs join triggers and its output joins always-uploaded
artifacts. Local source41df62e passed one assembly compile, 32 exact undefined
symbols and 27 unique direct call relocations. All 488 captured input Git blobs
are unchanged here, as recorded in `preflight-source-closure.json`.

The full ext2 job budget changes from 180 to 360 minutes. The original714 run
was cancelled at the old budget with its matrix incomplete. This is a timing
inference; its raw runner diagnostic was unavailable. All 97 targets, order,
individual timeouts, 23 cache controls, stack budgets, PIO, final receipt and
assertions remain unchanged. Removing the nine preflight wiring lines and
restoring 180 reproduces the complete original workflow byte for byte. Existing
in-progress jobs are not cancelled.

The IST1 consumer requires the producer's exact v2 schema. Reversing that one
string reproduces the complete old workflow. Original run49379607604 passed
the native build and 59 static controls, then failed its stale v1 assertion.
Root compared its full 198,001-byte API log to the retained Git blob and checked
all original evidence manifest files. No later receipt assertion is credited
in that failed job. All 59 controls, 16,384-byte stack budget and remaining
receipt assertions are unchanged.

Original evidence remains separately attributed:

- `../runtime98-assembly-preflight-local-41df62e-20261214/` contains all 523
  original files with exact archived bytes and modes; no HIA subject or guest.
- `../runtime98-714-ci-timeout-20261214/` preserves cancelled-job metadata and
  original raw-log 404 response; no completed matrix or ZIP-member claim.
- `../runtime98-ist1-receipt-failure-20261214/` preserves the full original
  failure log, API metadata, schema binding and static PASS stdout observation.
- `retained-files.json` identifies all 38 selected new/changed files, before
  this explanation and its two inventories.

The still-running 8e6 ext2 campaign retains its own exact source and result.
This new workflow still requires independent complete success. CI repairs do
not change original native providers or instructions. Default main runtime
remains its qualified 87-object checkpoint. Runtime98 qualification remains
pending, `full_hia_rewrite_complete=false`, and full Linux acceptance **HOLD**.
