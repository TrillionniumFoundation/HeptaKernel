# Current102 fstat module-parser correction

The first real current102 fstat campaign failed in the newly added observation
wrapper. The original PC-A and PC-B guest oracles completed with 36 and 34
returns respectively, but the wrapper raised `TypeError` while binding PC-B's
module dump. The complete four-case campaign therefore remains FAIL in this
record. The original report and both original guest output trees are retained;
no failed report is rewritten as a success.

`original.predictions()` invokes `disk_init_pmm_observer.parse_handoff()`, whose
module records are `(start, end)` tuples. The added wrapper had confused these
with dictionaries from the separate `support.handoff()` display interface.
The correction validates the actual endpoint pair, derives its length, and
keeps the exact address, file length, QMP request and response checks.

Seventeen local boundary tests pass. The module-bearing fixture now decodes
synthetic Multiboot bytes through the unchanged production PMM parser. It
checks saved JSON round trips and rejects altered extents, record schemas,
dump addresses and dump sizes. These are parser and input-boundary tests:
they compile no HIA and execute no guest. A separate fresh output directory
is required for the corrected four-case actual campaign and saved replay.

The failed job's authoritative status is exit 1, not timeout or cancellation.
Its top report has 606 source inputs, two attempted original cases, and one
completed wrapper case binding. The adjacent failure receipt retains the
actual report identity and the two original case results without equating
them with whole-campaign qualification.
